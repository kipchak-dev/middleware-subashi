<?php

namespace Kipchak\Middleware\Subashi\tests\Unit\Conditions;

use Kipchak\Middleware\Subashi\Conditions\PathCondition;
use Kipchak\Middleware\Subashi\tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Slim\Factory\AppFactory;

/**
 * The firewall and the router see the same path. Each request is routed through a real Slim application with a
 * catch-all route, which records the path the router matched; the path condition must give the same value.
 */
class PathRouterAgreementTest extends TestCase
{
    #[DataProvider('paths')]
    public function testThePathConditionSeesWhatTheRouterRoutes(string $path): void
    {
        $request = $this->makeRequest(uri: 'https://example.com' . $path);

        $this->assertSame($this->routedPath($request), (new PathCondition())->extract($request, []));
    }

    public static function paths(): array
    {
        return [
            'an encoded dot' => ['/%2eenv'],
            'an encoded upper-case dot' => ['/%2Egit/config'],
            'an encoded letter' => ['/%61dmin'],
            'an encoded slash' => ['/%2Fadmin'],
            'a path encoded twice' => ['/%252eenv'],
            'a plus' => ['/a+b'],
            'an encoded quote' => ['/files/IT%27S.d/a'],
            'a literal quote' => ["/files/it's"],
            'encoded dot segments' => ['/static/%2e%2e/%2e%2e/etc/passwd'],
            'an encoded space' => ['/users/john%20smith'],
        ];
    }

    private function routedPath(ServerRequestInterface $request): string
    {
        $seen = null;
        $app = AppFactory::create();
        $app->any('/{path:.*}', function (ServerRequestInterface $request, ResponseInterface $response, array $args) use (&$seen) {
            $seen = '/' . $args['path'];

            return $response;
        });
        $app->handle($request);

        $this->assertNotNull($seen, 'the catch-all route was not reached');

        return $seen;
    }
}
