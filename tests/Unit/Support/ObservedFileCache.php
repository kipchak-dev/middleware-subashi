<?php

declare(strict_types=1);

namespace Kipchak\Middleware\Subashi\tests\Unit\Support;

use Symfony\Component\Cache\Adapter\FilesystemAdapter;
use Symfony\Component\Cache\CacheItem;

/**
 * The real file cache, which records each prune in a file that several processes share. It can be told to fail,
 * and to pause after finding that no prune is recorded, which holds that moment open for competing processes.
 */
final class ObservedFileCache extends FilesystemAdapter
{
    public ?string $failure = null;
    public bool $incomplete = false;
    public int $pause = 0;

    public function __construct(private readonly string $directoryRoot)
    {
        parent::__construct('prune-test', 0, $directoryRoot . '/cache');
    }

    public function getItem(mixed $key): CacheItem
    {
        $item = parent::getItem($key);
        if ($key === 'kipchak.subashi.pruned' && !$item->isHit()) {
            usleep($this->pause);
        }

        return $item;
    }

    public function prune(): bool
    {
        file_put_contents($this->directoryRoot . '/prunes', "prune\n", FILE_APPEND | LOCK_EX);
        if ($this->failure !== null) {
            throw new \RuntimeException($this->failure);
        }

        return parent::prune() && !$this->incomplete;
    }

    public function prunes(): int
    {
        return is_file($this->directoryRoot . '/prunes') ? count(file($this->directoryRoot . '/prunes')) : 0;
    }
}
