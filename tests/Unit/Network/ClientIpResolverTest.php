<?php

namespace Kipchak\Middleware\Subashi\tests\Unit\Network;

use Kipchak\Middleware\Subashi\Network\ClientIpResolver;
use Kipchak\Middleware\Subashi\tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

class ClientIpResolverTest extends TestCase
{
    private const BEHIND_PROXY = [
        'sources' => ['header:X-Forwarded-For', 'remote_addr'],
        'trusted_proxies' => ['10.0.0.0/8'],
    ];

    public function testDefaultsToRemoteAddr(): void
    {
        $request = $this->makeRequest(serverParams: ['REMOTE_ADDR' => '198.51.100.20']);

        $this->assertSame('198.51.100.20', (new ClientIpResolver())->resolve($request));
    }

    public function testDefaultConfigurationIgnoresForwardingHeaders(): void
    {
        // Nothing is trusted by default, so a spoofed header cannot move the
        // client address and evade a geo or IP rule.
        $request = $this->makeRequest(
            serverParams: ['REMOTE_ADDR' => '198.51.100.20'],
            headers: ['X-Forwarded-For' => '8.8.8.8']
        );

        $this->assertSame('198.51.100.20', (new ClientIpResolver())->resolve($request));
    }

    public function testReturnsNullWhenNothingResolves(): void
    {
        $this->assertNull((new ClientIpResolver())->resolve($this->makeRequest()));
    }

    public function testReadsForwardedForFromATrustedProxy(): void
    {
        $request = $this->makeRequest(
            serverParams: ['REMOTE_ADDR' => '10.1.2.3'],
            headers: ['X-Forwarded-For' => '203.0.113.9']
        );

        $this->assertSame('203.0.113.9', (new ClientIpResolver(self::BEHIND_PROXY))->resolve($request));
    }

    public function testIgnoresForwardedForFromAnUntrustedPeer(): void
    {
        $request = $this->makeRequest(
            serverParams: ['REMOTE_ADDR' => '198.51.100.20'],
            headers: ['X-Forwarded-For' => '8.8.8.8']
        );

        $this->assertSame('198.51.100.20', (new ClientIpResolver(self::BEHIND_PROXY))->resolve($request));
    }

    public function testFallsBackToRemoteAddrWhenTheTrustedProxySendsNoHeader(): void
    {
        $request = $this->makeRequest(serverParams: ['REMOTE_ADDR' => '10.1.2.3']);

        $this->assertSame('10.1.2.3', (new ClientIpResolver(self::BEHIND_PROXY))->resolve($request));
    }

    public function testTakesTheLeftmostEntryOfAForwardedForChain(): void
    {
        $request = $this->makeRequest(
            serverParams: ['REMOTE_ADDR' => '10.1.2.3'],
            headers: ['X-Forwarded-For' => '203.0.113.9, 70.41.3.18, 150.172.238.178']
        );

        $this->assertSame('203.0.113.9', (new ClientIpResolver(self::BEHIND_PROXY))->resolve($request));
    }

    public function testChainPositionLastTakesTheRightmostEntry(): void
    {
        $request = $this->makeRequest(
            serverParams: ['REMOTE_ADDR' => '10.1.2.3'],
            headers: ['X-Forwarded-For' => '203.0.113.9, 70.41.3.18, 150.172.238.178']
        );

        $resolver = new ClientIpResolver(self::BEHIND_PROXY + ['chain_position' => 'last']);

        $this->assertSame('150.172.238.178', $resolver->resolve($request));
    }

    public function testSkipsUnparseableChainEntries(): void
    {
        $request = $this->makeRequest(
            serverParams: ['REMOTE_ADDR' => '10.1.2.3'],
            headers: ['X-Forwarded-For' => 'unknown, _hidden, 203.0.113.9']
        );

        $this->assertSame('203.0.113.9', (new ClientIpResolver(self::BEHIND_PROXY))->resolve($request));
    }

    public function testReturnsNullWhenNoChainEntryIsAnAddressAndThereIsNoRemoteAddr(): void
    {
        $request = $this->makeRequest(
            serverParams: ['REMOTE_ADDR' => '10.1.2.3'],
            headers: ['X-Forwarded-For' => 'unknown, _hidden']
        );

        $resolver = new ClientIpResolver(['sources' => ['header:X-Forwarded-For'], 'trusted_proxies' => ['10.0.0.0/8']]);

        $this->assertNull($resolver->resolve($request));
    }

    public function testSourcesAreTriedInOrder(): void
    {
        $request = $this->makeRequest(
            serverParams: ['REMOTE_ADDR' => '10.1.2.3'],
            headers: ['X-Forwarded-For' => '203.0.113.9', 'CF-Connecting-IP' => '198.51.100.77']
        );

        $resolver = new ClientIpResolver([
            'sources' => ['header:CF-Connecting-IP', 'header:X-Forwarded-For', 'remote_addr'],
            'trusted_proxies' => ['10.0.0.0/8'],
        ]);

        $this->assertSame('198.51.100.77', $resolver->resolve($request));
    }

    public function testAMissingHeaderSourceFallsThroughToTheNextOne(): void
    {
        $request = $this->makeRequest(
            serverParams: ['REMOTE_ADDR' => '10.1.2.3'],
            headers: ['X-Forwarded-For' => '203.0.113.9']
        );

        $resolver = new ClientIpResolver([
            'sources' => ['header:CF-Connecting-IP', 'header:X-Forwarded-For'],
            'trusted_proxies' => ['10.0.0.0/8'],
        ]);

        $this->assertSame('203.0.113.9', $resolver->resolve($request));
    }

    public function testReadsHeadersFromServerParamsWhenPsr7HeadersAreNotPopulated(): void
    {
        $request = $this->makeRequest(serverParams: [
            'REMOTE_ADDR' => '10.1.2.3',
            'HTTP_X_FORWARDED_FOR' => '203.0.113.9',
        ]);

        $this->assertSame('203.0.113.9', (new ClientIpResolver(self::BEHIND_PROXY))->resolve($request));
    }

    public function testWildcardTrustsAnyPeer(): void
    {
        $request = $this->makeRequest(
            serverParams: ['REMOTE_ADDR' => '198.51.100.20'],
            headers: ['X-Forwarded-For' => '203.0.113.9']
        );

        $resolver = new ClientIpResolver([
            'sources' => ['header:X-Forwarded-For', 'remote_addr'],
            'trusted_proxies' => ['*'],
        ]);

        $this->assertSame('203.0.113.9', $resolver->resolve($request));
    }

    #[DataProvider('trustedProxyMatches')]
    public function testTrustedProxyMatching(string $peer, array $trusted, bool $shouldTrust): void
    {
        $request = $this->makeRequest(
            serverParams: ['REMOTE_ADDR' => $peer],
            headers: ['X-Forwarded-For' => '203.0.113.9']
        );

        $resolver = new ClientIpResolver([
            'sources' => ['header:X-Forwarded-For', 'remote_addr'],
            'trusted_proxies' => $trusted,
        ]);

        $this->assertSame($shouldTrust ? '203.0.113.9' : $peer, $resolver->resolve($request));
    }

    public static function trustedProxyMatches(): array
    {
        return [
            'exact address' => ['10.1.2.3', ['10.1.2.3'], true],
            'exact address, no match' => ['10.1.2.4', ['10.1.2.3'], false],
            'byte-aligned cidr' => ['10.1.2.3', ['10.1.0.0/16'], true],
            'byte-aligned cidr, outside' => ['10.2.2.3', ['10.1.0.0/16'], false],
            'unaligned cidr, inside' => ['192.168.3.9', ['192.168.0.0/22'], true],
            'unaligned cidr, outside' => ['192.168.4.1', ['192.168.0.0/22'], false],
            'cidr /0 trusts everything' => ['8.8.8.8', ['0.0.0.0/0'], true],
            'ipv6 cidr' => ['2001:db8::5', ['2001:db8::/32'], true],
            'ipv6 cidr, outside' => ['2001:dba::5', ['2001:db8::/32'], false],
            'ipv4 peer against ipv6 range' => ['10.1.2.3', ['2001:db8::/32'], false],
            'malformed entries are ignored' => ['10.1.2.3', ['not-an-ip', '10.0.0.0/8'], true],
        ];
    }

    #[DataProvider('decoratedAddresses')]
    public function testStripsProxyDecoration(string $sent, ?string $expected): void
    {
        $request = $this->makeRequest(
            serverParams: ['REMOTE_ADDR' => '10.1.2.3'],
            headers: ['X-Forwarded-For' => $sent]
        );

        $resolver = new ClientIpResolver(['sources' => ['header:X-Forwarded-For'], 'trusted_proxies' => ['10.0.0.0/8']]);

        $this->assertSame($expected, $resolver->resolve($request));
    }

    public static function decoratedAddresses(): array
    {
        return [
            'ipv4 with port' => ['203.0.113.9:41234', '203.0.113.9'],
            'bracketed ipv6' => ['[2001:db8::1]', '2001:db8::1'],
            'bracketed ipv6 with port' => ['[2001:db8::1]:443', '2001:db8::1'],
            'bare ipv6' => ['2001:db8::1', '2001:db8::1'],
            'ipv6 with zone id' => ['fe80::1%eth0', 'fe80::1'],
            'surrounding whitespace' => ['  203.0.113.9  ', '203.0.113.9'],
            'unterminated bracket' => ['[2001:db8::1', null],
            'not an address' => ['example.com', null],
        ];
    }
}
