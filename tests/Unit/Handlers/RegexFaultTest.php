<?php

namespace Kipchak\Middleware\Subashi\tests\Unit\Handlers;

use Kipchak\Middleware\Subashi\Handlers\Firewall;
use Kipchak\Middleware\Subashi\Rules\Patterns;
use Kipchak\Middleware\Subashi\tests\Unit\Support\MemoryCounterStore;
use Kipchak\Middleware\Subashi\tests\Unit\TestCase;
use Monolog\Logger;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Slim\Psr7\Response;

/**
 * A regular expression that compiled but cannot be evaluated against a request fails closed for its list: it blocks
 * in the blacklist, applies in a rate-limit rule, and does not exempt in the whitelist. A regular expression that does
 * not compile never matches, and is logged once, when the firewall is constructed.
 */
class RegexFaultTest extends TestCase
{
    /** A path that decodes to bytes that are not valid UTF-8, so a pattern with the u modifier cannot be evaluated. */
    private const INVALID_UTF8 = 'https://example.com/%ff/.env';

    public function testABlacklistRuleThatCannotBeEvaluatedBlocks(): void
    {
        $firewall = $this->firewall(['blacklist' => [$this->rule('Env, unicode', '/\\.env/iu')]]);

        $this->assertSame(403, $this->send($firewall, self::INVALID_UTF8)->getStatusCode());
        $this->assertFaultLogged('Env, unicode');
    }

    public function testAWhitelistRuleThatCannotBeEvaluatedDoesNotExempt(): void
    {
        $firewall = $this->firewall([
            'whitelist' => [$this->rule('Everything, unicode', '/./u')],
            'blacklist' => [$this->rule('Env', '/\\.env/i')],
        ]);

        // Not exempted, so the blacklist still blocks it.
        $this->assertSame(403, $this->send($firewall, self::INVALID_UTF8)->getStatusCode());
    }

    public function testARateLimitRuleThatCannotBeEvaluatedApplies(): void
    {
        $config = [
            'rate_limiting' => ['enabled' => true],
            'rate_limit_rules' => [$this->rule('One request, unicode', '/./u') + [
                'rate_limit' => ['limit' => 1, 'window' => 60, 'key_prefix' => 'rl', 'key_source' => 'ip'],
            ]],
        ];
        $firewall = new Firewall(config: $config, logger: new Logger('test', [$this->logHandler]), store: new MemoryCounterStore());

        $this->assertSame(200, $this->send($firewall, 'https://example.com/%ff/x')->getStatusCode());
        $this->assertSame(429, $this->send($firewall, 'https://example.com/%ff/x')->getStatusCode());
    }

    public function testAnyEvaluationErrorOfACompiledPatternBlocks(): void
    {
        // The pattern compiles. The replaceable match function then fails with an error that no list of codes names,
        // and the request is still blocked.
        $config = ['blacklist' => [$this->rule('Admin', '/admin/')]];
        $firewall = new class (config: $config, logger: new Logger('test', [$this->logHandler])) extends Firewall {
            protected function createPatterns(): Patterns
            {
                return Patterns::fromConfig($this->config, $this->logger, static::PRODUCT, static fn (): false => false);
            }
        };

        $this->assertSame(403, $this->send($firewall, 'https://example.com/anything')->getStatusCode());
        $this->assertFaultLogged('Admin');
    }

    public function testThePatternIsCompiledOnceNotPerRequest(): void
    {
        $calls = 0;
        $patterns = new Patterns(function (string $pattern, string $subject) use (&$calls): int {
            $calls++;

            return 0;
        });

        $patterns->matches('/a/', 'x');
        $patterns->matches('/a/', 'y');

        // Only the evaluations go through the match function; the compile check ran once, outside it.
        $this->assertSame(2, $calls);
        $this->assertTrue($patterns->compiles('/a/'));
    }

    public function testAPatternThatDoesNotCompileBlocksNothingAndIsLoggedOnceAtStart(): void
    {
        $firewall = $this->firewall(['blacklist' => [$this->rule('Typo', '/(unclosed/')]]);

        $atStart = $this->logRecords();
        $this->assertCount(1, $atStart);
        $this->assertSame('ERROR', $atStart[0]['level']);
        $this->assertSame('Subashi: a regular expression does not compile, so its condition never matches.', $atStart[0]['message']);
        $this->assertSame(['rule' => 'Typo', 'list' => 'blacklist'], $atStart[0]['context']);

        $this->assertSame(200, $this->send($firewall, 'https://example.com/anything')->getStatusCode());
        $this->assertSame(200, $this->send($firewall, 'https://example.com/(unclosed')->getStatusCode());
        $this->assertCount(1, $this->logRecords(), 'a pattern that does not compile was logged again on a request');
    }

    public function testTheFaultLogNeverHoldsTheRequestValue(): void
    {
        $firewall = $this->firewall(['blacklist' => [$this->rule('Env, unicode', '/\\.env/iu')]]);

        $this->send($firewall, 'https://example.com/%ff/secret-token.env');

        foreach ($this->logRecords() as $record) {
            if ($record['message'] === 'Subashi: request blocked.') {
                continue; // the block line records the raw path by design
            }
            $this->assertStringNotContainsString('secret-token', json_encode($record['context'], JSON_INVALID_UTF8_SUBSTITUTE));
        }
    }

    private function rule(string $name, string $pattern): array
    {
        return ['name' => $name, 'conditions' => [['type' => 'path', 'operator' => 'regex', 'value' => $pattern]]];
    }

    private function send(Firewall $firewall, string $uri): ResponseInterface
    {
        return $firewall->process($this->makeRequest(uri: $uri, serverParams: ['REMOTE_ADDR' => '203.0.113.9']), new class implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return new Response(200);
            }
        });
    }

    private function assertFaultLogged(string $ruleName): void
    {
        $faults = array_values(array_filter(
            $this->logRecords(),
            fn ($r) => $r['message'] === 'Subashi: a regular expression could not be evaluated against the request.'
        ));
        $this->assertNotEmpty($faults, 'the evaluation fault was not logged');
        $this->assertSame($ruleName, $faults[0]['context']['rule']);
    }
}
