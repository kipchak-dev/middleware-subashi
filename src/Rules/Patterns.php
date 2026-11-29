<?php

declare(strict_types=1);

namespace Kipchak\Middleware\Subashi\Rules;

use Psr\Log\LoggerInterface;

/**
 * Whether each regular expression compiles, decided once, and the evaluation of a pattern against a subject.
 *
 * The firewall compiles every regex pattern in its configuration when it is constructed (fromConfig). A pattern that
 * does not compile never matches, and is logged once, by rule name. A pattern that compiled and then fails against a
 * request raises EvaluationFault, whatever the error code, so no error code can be read as "no match".
 *
 * Safe in FrankenPHP worker mode: the record only grows with the patterns in the configuration, which does not change
 * in a running worker, and it never holds a request value.
 */
final class Patterns
{
    /** @var array<string, bool> Whether each pattern compiles. */
    private array $compiles = [];

    private \Closure $match;

    /**
     * @param (callable(string, string): (int|false))|null $match Replaces preg_match; for tests only.
     */
    public function __construct(?callable $match = null)
    {
        $this->match = $match !== null
            ? \Closure::fromCallable($match)
            : static fn (string $pattern, string $subject): int|false => preg_match($pattern, $subject);
    }

    /**
     * Compiles every regex pattern in the whitelist, the blacklist and the rate-limit rules, and logs each pattern
     * that does not compile once, by rule name.
     */
    public static function fromConfig(array $config, LoggerInterface $logger, string $product, ?callable $match = null): self
    {
        $patterns = new self($match);
        foreach (['whitelist', 'blacklist', 'rate_limit_rules'] as $list) {
            $rules = $config[$list] ?? [];
            if (!is_array($rules)) {
                continue;
            }
            foreach ($rules as $rule) {
                if (!is_array($rule) || !is_array($rule['conditions'] ?? null)) {
                    continue;
                }
                foreach ($rule['conditions'] as $condition) {
                    if (!is_array($condition) || ($condition['operator'] ?? null) !== 'regex' || !is_string($condition['value'] ?? null)) {
                        continue;
                    }
                    if (!$patterns->compiles($condition['value'])) {
                        $logger->error("{$product}: a regular expression does not compile, so its condition never matches.", [
                            'rule' => (string) ($rule['name'] ?? 'unnamed'),
                            'list' => $list,
                        ]);
                    }
                }
            }
        }

        return $patterns;
    }

    /**
     * Whether the pattern compiles. A pattern not seen before (one used outside the configuration) is compiled once
     * here and recorded.
     */
    public function compiles(string $pattern): bool
    {
        if (!array_key_exists($pattern, $this->compiles)) {
            set_error_handler(static fn (): bool => true);
            try {
                $this->compiles[$pattern] = preg_match($pattern, '') !== false;
            } finally {
                restore_error_handler();
            }
        }

        return $this->compiles[$pattern];
    }

    /**
     * @return bool Whether the subject matches. False for a pattern that does not compile.
     *
     * @throws EvaluationFault When a pattern that compiled cannot be evaluated against the subject.
     */
    public function matches(string $pattern, string $subject): bool
    {
        if (!$this->compiles($pattern)) {
            return false;
        }

        set_error_handler(static fn (): bool => true);
        try {
            $result = ($this->match)($pattern, $subject);
        } finally {
            restore_error_handler();
        }

        if ($result === false) {
            throw new EvaluationFault(preg_last_error_msg());
        }

        return $result === 1;
    }
}
