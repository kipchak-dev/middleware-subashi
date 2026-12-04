<?php

// Counts one key many times, as one of several concurrent processes. Used by PruningTest.
// Usage: php prune-worker.php <directory> <start time> <increments>

declare(strict_types=1);

use Kipchak\Middleware\Subashi\RateLimit\LockedCacheCounterStore;
use Kipchak\Middleware\Subashi\tests\Unit\Support\ObservedFileCache;

require __DIR__ . '/../../../vendor/autoload.php';

[, $directory, $start, $increments] = $argv;

$cache = new ObservedFileCache($directory);
$cache->pause = 100_000;
$store = new LockedCacheCounterStore($cache, $directory . '/locks');

// All processes start together, so that they find the prune due at the same moment.
time_sleep_until((float) $start);
for ($i = 0; $i < (int) $increments; $i++) {
    $store->increment('shared', 60);
}
