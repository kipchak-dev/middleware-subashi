<?php

declare(strict_types=1);

namespace Kipchak\Middleware\Subashi\Rules;

use Kipchak\Middleware\Subashi\Conditions\ConditionTypeHandler;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * Evaluates rules: a rule matches when every one of its conditions matches, and a rule with no conditions
 * never matches (otherwise an empty rule would block everything).
 *
 * A regex condition that cannot be evaluated against a request (EvaluationFault) takes the value the caller gives
 * for its list, so that it fails closed: true in the blacklist and in rate-limit rules, false in the whitelist. It is
 * logged with the rule name and the error, never with the request value.
 */
final class RuleMatcher
{
    /** @var array<string, ConditionTypeHandler> */
    private array $handlers = [];

    private readonly Patterns $patterns;
    private readonly LoggerInterface $logger;

    /**
     * @param iterable<ConditionTypeHandler> $handlers
     */
    public function __construct(
        iterable $handlers,
        ?Patterns $patterns = null,
        ?LoggerInterface $logger = null,
        private readonly string $product = 'Subashi',
    ) {
        foreach ($handlers as $handler) {
            $this->handlers[$handler->getType()] = $handler;
        }
        $this->patterns = $patterns ?? new Patterns();
        $this->logger = $logger ?? new NullLogger();
    }

    /**
     * @param bool $faultMatches What a condition that cannot be evaluated counts as: true for the blacklist and
     *                           rate-limit rules, false (the default) for the whitelist.
     */
    public function matches(ServerRequestInterface $request, array $rule, bool $faultMatches = false): bool
    {
        $conditions = $rule['conditions'] ?? [];
        if (!is_array($conditions) || $conditions === []) {
            return false;
        }

        foreach ($conditions as $condition) {
            if (!is_array($condition) || !$this->matchesCondition($request, $rule, $condition, $faultMatches)) {
                return false;
            }
        }

        return true;
    }

    /**
     * The first rule in the list that matches, or null.
     */
    public function firstMatch(ServerRequestInterface $request, array $rules, bool $faultMatches = false): ?array
    {
        foreach ($rules as $rule) {
            if (is_array($rule) && $this->matches($request, $rule, $faultMatches)) {
                return $rule;
            }
        }

        return null;
    }

    public function extract(ServerRequestInterface $request, array $condition): mixed
    {
        $handler = $this->handlers[$condition['type'] ?? ''] ?? null;

        return $handler?->extract($request, $condition);
    }

    private function matchesCondition(ServerRequestInterface $request, array $rule, array $condition, bool $faultMatches): bool
    {
        try {
            return Operators::compare(
                $this->extract($request, $condition),
                $condition,
                (string) ($condition['operator'] ?? 'equals'),
                $this->patterns,
            );
        } catch (EvaluationFault $fault) {
            $this->logger->warning("{$this->product}: a regular expression could not be evaluated against the request.", [
                'rule' => (string) ($rule['name'] ?? 'unnamed'),
                'error' => $fault->getMessage(),
                'counted_as' => $faultMatches ? 'match' : 'no match',
            ]);

            return $faultMatches;
        }
    }
}
