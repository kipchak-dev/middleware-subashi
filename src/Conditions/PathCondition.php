<?php

namespace Kipchak\Middleware\Subashi\Conditions;

use Psr\Http\Message\ServerRequestInterface;

/**
 * The request path as the router acts on it: decoded once with rawurldecode, which is what Slim's RouteResolver
 * applies before it matches a route. A rule therefore sees `/%2eenv` as `/.env` and `/%61dmin` as `/admin`. A path
 * encoded twice is decoded once only (`/%252eenv` is seen as `/%2eenv`), as the router does, and `+` stays `+`.
 * The path is not otherwise normalised: dot segments and doubled slashes are kept, as the router keeps them.
 *
 * Log lines keep the raw path, so the evidence of an encoded attempt is not lost.
 */
class PathCondition implements ConditionTypeHandler
{
    public function getType(): string
    {
        return 'path';
    }

    public function extract(ServerRequestInterface $request, array $condition): mixed
    {
        return rawurldecode($request->getUri()->getPath());
    }
}
