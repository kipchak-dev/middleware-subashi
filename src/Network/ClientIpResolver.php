<?php

namespace Kipchak\Middleware\Subashi\Network;

use Psr\Http\Message\ServerRequestInterface;

/**
 * Works out which address to treat as the client's. Off unless `client_ip` is configured: the open Firewall uses
 * RemoteAddress (the connecting address) when the setting is absent, so nothing changes for an existing install.
 * This class was Subashi Pro's; it moved into the open edition in 1.45, and Pro's class of the same name extends it.
 *
 * Every rule that matters - ip, geo_country, asn, and per-IP rate limiting -
 * hangs off this answer, so getting it wrong either blinds the firewall or
 * hands an attacker a bypass. Forwarding headers are set by whoever is in
 * front of the application, and anyone on the internet can send one. They are
 * therefore only read when the direct peer is a configured trusted proxy.
 *
 * Configured under `client_ip`:
 *
 *   'client_ip' => [
 *       'sources' => ['header:X-Forwarded-For', 'remote_addr'],
 *       'trusted_proxies' => ['10.0.0.0/8'],
 *       'chain_position' => 'first',
 *   ],
 *
 * Sources are tried in order and the first that yields a valid address wins,
 * so put the forwarding headers ahead of remote_addr. The default is
 * `['remote_addr']` with no trusted proxies: correct, unspoofable, and blind
 * to anything in front of it until you say what to trust.
 */
class ClientIpResolver implements ClientIp
{
    private const DEFAULT_SOURCES = ['remote_addr'];

    private array $config;

    /** @var list<array{0: string, 1: int}>|null cached parsed trusted proxy ranges */
    private ?array $trustedRanges = null;

    public function __construct(array $config = [])
    {
        $this->config = $config;
    }

    public function resolve(ServerRequestInterface $request): ?string
    {
        return $this->resolveWithSource($request)['ip'];
    }

    /**
     * Resolution, plus how it got there. The firewall only needs the address;
     * the diagnostics endpoint needs to be able to explain it.
     *
     * @return array{ip: ?string, source: ?string, remote_addr: ?string, peer_trusted: bool, sources: list<string>}
     */
    public function resolveWithSource(ServerRequestInterface $request): array
    {
        $serverParams = $request->getServerParams();
        $remoteAddr = $this->normalise($serverParams['REMOTE_ADDR'] ?? null);
        $sources = $this->sources();
        $peerTrusted = $this->peerIsTrusted($remoteAddr);

        $result = [
            'ip' => null,
            'source' => null,
            'remote_addr' => $remoteAddr,
            'peer_trusted' => $peerTrusted,
            'sources' => $sources,
        ];

        foreach ($sources as $source) {
            if ($source === 'remote_addr') {
                if ($remoteAddr !== null) {
                    return ['ip' => $remoteAddr, 'source' => $source] + $result;
                }
                continue;
            }

            if (!str_starts_with($source, 'header:')) {
                continue;
            }

            // A forwarding header is only as trustworthy as the hop that set it.
            if (!$peerTrusted) {
                continue;
            }

            $ip = $this->fromChain($this->headerValue($request, substr($source, 7)));
            if ($ip !== null) {
                return ['ip' => $ip, 'source' => $source] + $result;
            }
        }

        return $result;
    }

    /**
     * @return list<string>
     */
    private function sources(): array
    {
        $sources = $this->config['sources'] ?? self::DEFAULT_SOURCES;

        return is_array($sources) && $sources !== []
            ? array_values(array_map(strval(...), $sources))
            : self::DEFAULT_SOURCES;
    }

    private function headerValue(ServerRequestInterface $request, string $name): string
    {
        $value = $request->getHeaderLine($name);
        if ($value !== '') {
            return $value;
        }

        // Some SAPIs hand Slim the request without populating PSR-7 headers.
        $key = 'HTTP_' . strtoupper(str_replace('-', '_', $name));

        return (string) ($request->getServerParams()[$key] ?? '');
    }

    /**
     * Reads one address out of a possibly comma-separated forwarding header.
     *
     * `X-Forwarded-For: 203.0.113.9, 70.41.3.18, 150.172.238.178` is a chain:
     * the leftmost entry is the original client as reported by the first proxy,
     * and each hop appends the peer it saw. Only the rightmost entry was
     * written by your own infrastructure - everything to its left is a claim
     * the previous hop passed along.
     *
     * `chain_position` selects which end to read. 'first' (the default) takes
     * the leftmost, which is what you want when your edge proxy overwrites the
     * header. 'last' takes the rightmost, which is unspoofable but is your
     * proxy's address if there is more than one hop.
     *
     * Entries that are not valid addresses (`unknown`, obfuscated identifiers)
     * are skipped rather than failing the whole lookup.
     */
    private function fromChain(string $value): ?string
    {
        if (trim($value) === '') {
            return null;
        }

        $entries = array_values(array_filter(
            array_map(trim(...), explode(',', $value)),
            static fn (string $entry): bool => $entry !== ''
        ));

        if (($this->config['chain_position'] ?? 'first') === 'last') {
            $entries = array_reverse($entries);
        }

        foreach ($entries as $entry) {
            $ip = $this->normalise($entry);
            if ($ip !== null) {
                return $ip;
            }
        }

        return null;
    }

    /**
     * Strips the decoration real proxies add - port suffixes, IPv6 brackets,
     * zone identifiers - and rejects anything that is not an IP address.
     */
    private function normalise(?string $value): ?string
    {
        if ($value === null) {
            return null;
        }

        $value = trim($value);
        if ($value === '') {
            return null;
        }

        if (str_starts_with($value, '[')) {
            // [2001:db8::1]:443
            $close = strpos($value, ']');
            if ($close === false) {
                return null;
            }
            $value = substr($value, 1, $close - 1);
        } elseif (substr_count($value, ':') === 1) {
            // 203.0.113.9:41234 - a bare IPv6 address always has more colons.
            $value = substr($value, 0, (int) strpos($value, ':'));
        }

        // fe80::1%eth0
        $zone = strpos($value, '%');
        if ($zone !== false) {
            $value = substr($value, 0, $zone);
        }

        return filter_var($value, FILTER_VALIDATE_IP) === false ? null : $value;
    }

    /**
     * Is the hop that reached us one we allow to speak for the client?
     *
     * `trusted_proxies` accepts addresses and CIDR ranges. The literal '*'
     * trusts any peer, which is only safe when nothing can reach the
     * application except a proxy that always overwrites the header.
     */
    private function peerIsTrusted(?string $remoteAddr): bool
    {
        $trusted = $this->config['trusted_proxies'] ?? [];
        if (!is_array($trusted) || $trusted === []) {
            return false;
        }

        if (in_array('*', $trusted, true)) {
            return true;
        }

        if ($remoteAddr === null) {
            return false;
        }

        $peer = inet_pton($remoteAddr);
        if ($peer === false) {
            return false;
        }

        foreach ($this->trustedRanges($trusted) as [$network, $bits]) {
            if (strlen($network) === strlen($peer) && $this->inRange($peer, $network, $bits)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param list<mixed> $trusted
     * @return list<array{0: string, 1: int}> packed network address and prefix length
     */
    private function trustedRanges(array $trusted): array
    {
        if ($this->trustedRanges !== null) {
            return $this->trustedRanges;
        }

        $ranges = [];
        foreach ($trusted as $entry) {
            $entry = trim((string) $entry);
            if ($entry === '' || $entry === '*') {
                continue;
            }

            $bits = null;
            if (str_contains($entry, '/')) {
                [$entry, $prefix] = explode('/', $entry, 2);
                $bits = (int) $prefix;
            }

            $network = inet_pton($entry);
            if ($network === false) {
                continue;
            }

            $maxBits = strlen($network) * 8;
            $ranges[] = [$network, $bits === null ? $maxBits : max(0, min($bits, $maxBits))];
        }

        return $this->trustedRanges = $ranges;
    }

    private function inRange(string $peer, string $network, int $bits): bool
    {
        $wholeBytes = intdiv($bits, 8);
        if ($wholeBytes > 0 && strncmp($peer, $network, $wholeBytes) !== 0) {
            return false;
        }

        $remainder = $bits % 8;
        if ($remainder === 0) {
            return true;
        }

        $mask = 0xFF << (8 - $remainder) & 0xFF;

        return (ord($peer[$wholeBytes]) & $mask) === (ord($network[$wholeBytes]) & $mask);
    }
}
