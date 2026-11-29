<?php

declare(strict_types=1);

namespace Kipchak\Middleware\Subashi\Rules;

/**
 * A regular expression that compiled could not be evaluated against this request: for example a pattern with the u
 * modifier and a subject that is not valid UTF-8, or a subject that reaches the backtracking or recursion limit.
 * It is neither a match nor a miss. The firewall gives it the meaning that fails closed for the list the rule is in.
 */
final class EvaluationFault extends \RuntimeException
{
}
