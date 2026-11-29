<?php

namespace Kipchak\Middleware\Subashi\tests\Unit\Conditions;

use Kipchak\Middleware\Subashi\Conditions\PathCondition;
use Kipchak\Middleware\Subashi\tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * A path condition sees the path decoded once with rawurldecode, as Slim's router acts on it.
 */
class PathConditionTest extends TestCase
{
    public function testExtractsPath(): void
    {
        $request = $this->makeRequest(uri: 'https://example.com/foo/bar');

        $this->assertSame('/foo/bar', (new PathCondition())->extract($request, []));
    }

    #[DataProvider('decodedOnce')]
    public function testThePathIsDecodedOnce(string $uri, string $expected): void
    {
        $request = $this->makeRequest(uri: $uri);

        $this->assertSame($expected, (new PathCondition())->extract($request, []));
    }

    public static function decodedOnce(): array
    {
        return [
            'an encoded dot' => ['https://example.com/%2eenv', '/.env'],
            'an encoded upper-case dot' => ['https://example.com/%2Egit/config', '/.git/config'],
            'an encoded letter' => ['https://example.com/%61dmin', '/admin'],
            'an encoded quote' => ['https://example.com/files/IT%27S.d/a', "/files/IT'S.d/a"],
            'a plus stays a plus' => ['https://example.com/a+b', '/a+b'],
            'an encoded slash decodes, as for the router' => ['https://example.com/%2Fadmin', '//admin'],
            'dot segments are kept' => ['https://example.com/static/%2e%2e/%2e%2e/etc/passwd', '/static/../../etc/passwd'],
        ];
    }

    public function testAPathEncodedTwiceIsDecodedOnlyOnce(): void
    {
        $request = $this->makeRequest(uri: 'https://example.com/%252eenv');

        $value = (new PathCondition())->extract($request, []);

        $this->assertSame('/%2eenv', $value);
        // The router also decodes once, so it routes /%2eenv as a literal path: the Sensitive File Access rule must
        // not match it.
        $this->assertSame(0, preg_match('/(\\.env|\\.git|\\.ssh|wp-config\\.php|config\\.php|web\\.config|\\.htaccess|\\.htpasswd|passwd|shadow)/i', $value));
    }
}
