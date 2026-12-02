<?php

namespace Kipchak\Middleware\Subashi\tests\Unit\Handlers;

use Kipchak\Middleware\Subashi\tests\Unit\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;

/**
 * 1.45: the open Firewall reads `client_ip`. Without it nothing changes (S1); with it, rate limits and `ip` rules judge
 * the address a trusted proxy reports (S5), and a client cannot choose its own counter (S2, S4).
 */
class ClientIpConfigTest extends TestCase
{
    private const RULES = [
        'rate_limiting' => ['enabled' => true, 'default_limit' => 3, 'default_window' => 60],
        'rate_limit_rules' => [[
            'name' => 'Per IP',
            'conditions' => [],
            'rate_limit' => ['limit' => 3, 'window' => 60, 'key_prefix' => 'ip', 'key_source' => 'ip'],
        ]],
    ];

    private const BEHIND_KONG = [
        'client_ip' => ['sources' => ['header:X-Real-IP', 'remote_addr'], 'trusted_proxies' => ['192.168.0.0/16']],
    ];

    private function behindProxy(string $client, string $peer = '192.168.1.5', array $extra = []): \Psr\Http\Message\ServerRequestInterface
    {
        return $this->makeRequest(serverParams: ['REMOTE_ADDR' => $peer], headers: ['X-Real-IP' => $client] + $extra);
    }

    public function testWithoutClientIpTheConnectingAddressIsTheClient(): void
    {
        // S1: no setting, no change. Two customers behind one proxy are still one address, as before.
        $firewall = $this->firewall(self::RULES, new ArrayAdapter());
        for ($i = 0; $i < 3; $i++) {
            $this->call($firewall, 'isRateLimited', $this->behindProxy('203.0.113.9'));
        }

        $this->assertTrue($this->call($firewall, 'isRateLimited', $this->behindProxy('203.0.113.10')), 'the header is ignored without client_ip');
    }

    public function testAnEmptyClientIpSettingChangesNothing(): void
    {
        $firewall = $this->firewall(self::RULES + ['client_ip' => []], new ArrayAdapter());
        for ($i = 0; $i < 3; $i++) {
            $this->call($firewall, 'isRateLimited', $this->behindProxy('203.0.113.9'));
        }

        $this->assertTrue($this->call($firewall, 'isRateLimited', $this->behindProxy('203.0.113.10')));
    }

    public function testCustomersBehindOneTrustedProxyAreCountedSeparately(): void
    {
        // S5: the real Firewall, the real limiter, the setting on.
        $firewall = $this->firewall(self::RULES + self::BEHIND_KONG, new ArrayAdapter());
        for ($i = 0; $i < 3; $i++) {
            $this->assertFalse($this->call($firewall, 'isRateLimited', $this->behindProxy('203.0.113.9')), "request $i");
        }

        $this->assertTrue($this->call($firewall, 'isRateLimited', $this->behindProxy('203.0.113.9')), 'the fourth of one customer is refused');
        $this->assertFalse($this->call($firewall, 'isRateLimited', $this->behindProxy('203.0.113.10')), 'a second customer behind the same proxy has its own counter');
        $this->assertTrue($this->call($firewall, 'isRateLimited', $this->behindProxy('203.0.113.9', '192.168.1.6')), 'the same customer through the other proxy pod is the same counter, and is still refused');
    }

    public function testAForgedHeaderFromAnUntrustedPeerDoesNotMoveTheCounter(): void
    {
        // S2 and S4: the peer is not a trusted proxy, so each forged address is ignored and the one real address runs out.
        $firewall = $this->firewall(self::RULES + self::BEHIND_KONG, new ArrayAdapter());
        for ($i = 0; $i < 3; $i++) {
            $this->call($firewall, 'isRateLimited', $this->behindProxy("10.9.$i.1", '198.51.100.7', ['X-Forwarded-For' => "10.8.$i.1"]));
        }

        $this->assertTrue($this->call($firewall, 'isRateLimited', $this->behindProxy('10.9.9.9', '198.51.100.7', ['X-Forwarded-For' => '10.8.9.9'])));
    }
}
