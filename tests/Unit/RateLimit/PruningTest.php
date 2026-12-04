<?php

declare(strict_types=1);

namespace Kipchak\Middleware\Subashi\tests\Unit\RateLimit;

use DI\Container;
use Kipchak\Driver\Filecache\Filecache;
use Kipchak\Middleware\Subashi\RateLimit\CounterStoreFactory;
use Kipchak\Middleware\Subashi\RateLimit\LockedCacheCounterStore;
use Kipchak\Middleware\Subashi\tests\Unit\Support\ObservedFileCache;
use Monolog\Handler\TestHandler;
use Monolog\Logger;
use PHPUnit\Framework\TestCase;
use Psr\Cache\CacheItemInterface;
use Psr\Cache\CacheItemPoolInterface;
use Symfony\Component\Cache\Adapter\FilesystemAdapter;

/**
 * Expired counters in a real file cache, in a temporary directory of its own.
 */
final class PruningTest extends TestCase
{
    private string $directory;

    private TestHandler $log;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir() . '/subashi-prune-' . bin2hex(random_bytes(6));
        mkdir($this->directory, 0700, true);
        $this->log = new TestHandler();
    }

    protected function tearDown(): void
    {
        exec('rm -rf ' . escapeshellarg($this->directory));
    }

    private function store(CacheItemPoolInterface $cache, int $interval): LockedCacheCounterStore
    {
        return new LockedCacheCounterStore($cache, $this->directory . '/locks', $interval, new Logger('test', [$this->log]));
    }

    private function files(string $directory): int
    {
        if (!is_dir($directory)) {
            return 0;
        }
        $files = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($directory, \FilesystemIterator::SKIP_DOTS));

        return iterator_count($files);
    }

    private function warnings(): int
    {
        return count(array_filter($this->log->getRecords(), fn ($record) => $record->level->getName() === 'WARNING'));
    }

    public function testExpiredCountersAreRemovedAfterTheInterval(): void
    {
        $cache = new FilesystemAdapter('prune-test', 0, $this->directory . '/cache');
        $store = $this->store($cache, 1);
        foreach (['a', 'b', 'c', 'd'] as $key) {
            $store->increment($key, 1);
        }

        sleep(3);
        $store->increment('live', 60);

        // The live counter and the record of the prune.
        $this->assertSame(2, $this->files($this->directory . '/cache'));
        $this->assertSame(1, $store->get('live'));
    }

    public function testNoSecondPruneRunsWithinTheInterval(): void
    {
        $cache = new ObservedFileCache($this->directory);
        $store = $this->store($cache, 60);
        $store->increment('old', 1);

        sleep(3);
        $store->increment('live', 60);

        $this->assertSame(1, $cache->prunes());
        // The expired counter waits for the next interval: it, the live counter and the record of the prune.
        $this->assertSame(3, $this->files($this->directory . '/cache'));
    }

    public function testCountersLeftByEarlierReleasesAreRemovedAndLiveCountsKept(): void
    {
        $cache = new FilesystemAdapter('prune-test', 0, $this->directory . '/cache');
        // Entries as 1.45 wrote them: [count, expiry], with nothing that prunes.
        foreach (['left-1' => -60, 'left-2' => -1, 'left-3' => 1, 'live' => 600] as $key => $lifetime) {
            $expiresAt = microtime(true) + max(1, $lifetime);
            $cache->save($cache->getItem($key)->set([7, $expiresAt])->expiresAfter(max(1, $lifetime)));
        }
        sleep(3);
        $this->assertSame(4, $this->files($this->directory . '/cache'));

        $store = $this->store($cache, 300);
        $this->assertSame(8, $store->increment('live', 600));

        $this->assertSame(2, $this->files($this->directory . '/cache'));
        $this->assertSame(8, $store->get('live'));
    }

    public function testConcurrentProcessesCountExactlyAndOnlyOnePrunes(): void
    {
        $start = microtime(true) + 1.0;
        $processes = [];
        $streams = [];
        for ($i = 0; $i < 16; $i++) {
            $processes[$i] = proc_open(
                [PHP_BINARY, __DIR__ . '/../Support/prune-worker.php', $this->directory, (string) $start, '50'],
                [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes,
            );
            $streams[$i] = $pipes;
        }
        foreach ($processes as $i => $process) {
            $output = stream_get_contents($streams[$i][1]) . stream_get_contents($streams[$i][2]);
            $this->assertSame(0, proc_close($process), "worker {$i} failed: {$output}");
        }

        $cache = new ObservedFileCache($this->directory);
        $this->assertSame(800, $this->store($cache, 300)->get('shared'));
        $this->assertSame(1, $cache->prunes());
    }

    public function testAPruneThatThrowsIsLoggedOnceAndTheRequestIsCounted(): void
    {
        $cache = new ObservedFileCache($this->directory);
        $cache->failure = 'disk fault';
        $store = $this->store($cache, 60);

        $this->assertSame(1, $store->increment('key', 60));
        $this->assertSame(2, $store->increment('key', 60));

        $this->assertSame(1, $cache->prunes(), 'not retried before the interval has passed');
        $this->assertSame(1, $this->warnings());
        $this->assertSame('disk fault', $this->log->getRecords()[0]->context['error']);
    }

    public function testAPruneThatLeavesEntriesBehindIsLogged(): void
    {
        $cache = new ObservedFileCache($this->directory);
        $cache->incomplete = true;

        $this->assertSame(1, $this->store($cache, 60)->increment('key', 60));
        $this->assertSame(1, $this->warnings());
    }

    public function testACacheThatCannotPruneIsOnlyCountedIn(): void
    {
        $cache = new class (new FilesystemAdapter('prune-test', 0, $this->directory . '/cache')) implements CacheItemPoolInterface {
            /** @var list<string> */
            public array $read = [];

            public function __construct(private readonly FilesystemAdapter $inner)
            {
            }

            public function getItem(string $key): CacheItemInterface
            {
                $this->read[] = $key;

                return $this->inner->getItem($key);
            }

            public function getItems(array $keys = []): iterable
            {
                return $this->inner->getItems($keys);
            }

            public function hasItem(string $key): bool
            {
                return $this->inner->hasItem($key);
            }

            public function clear(): bool
            {
                return $this->inner->clear();
            }

            public function deleteItem(string $key): bool
            {
                return $this->inner->deleteItem($key);
            }

            public function deleteItems(array $keys): bool
            {
                return $this->inner->deleteItems($keys);
            }

            public function save(CacheItemInterface $item): bool
            {
                return $this->inner->save($item);
            }

            public function saveDeferred(CacheItemInterface $item): bool
            {
                return $this->inner->saveDeferred($item);
            }

            public function commit(): bool
            {
                return $this->inner->commit();
            }
        };

        $this->assertSame(1, $this->store($cache, 60)->increment('key', 60));

        $this->assertSame(['key'], $cache->read);
        $this->assertSame(0, $this->warnings());
    }

    public function testTheFactoryGivesTheStoreTheLogger(): void
    {
        $cache = new ObservedFileCache($this->directory);
        $cache->failure = 'disk fault';
        $container = new Container();
        Filecache::initialise($container);
        $container->set('drivers.cache.file', $cache);
        $store = CounterStoreFactory::create([], new Logger('test', [$this->log]));

        $this->assertSame(1, $store->increment('key-' . bin2hex(random_bytes(6)), 60));

        $this->assertSame(1, $this->warnings());
    }

    public function testTheCommandInTheUpgradeNoteRemovesExpiredEntriesOnly(): void
    {
        $root = dirname(__DIR__, 3);
        $this->assertSame(1, preg_match('/^## Upgrading to 1\.46$.*?^```bash\n(php -r [^\n]+)\n```$/ms', file_get_contents($root . '/README.md'), $match));
        $run = function (string $name) use ($root, $match): void {
            $command = str_replace('<name in config/kipchak.api.php>', $name, $match[1]);
            $process = proc_open(['bash', '-c', $command], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $root, ['TMPDIR' => $this->directory] + getenv());
            $output = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
            $this->assertSame(0, proc_close($process), $output);
            $this->assertSame('', $output);
        };

        $cache = new FilesystemAdapter('my-api', 0, $this->directory . '/symfony-cache');
        $cache->save($cache->getItem('expired')->set([3, microtime(true) + 1])->expiresAfter(1));
        $cache->save($cache->getItem('live')->set([5, microtime(true) + 600])->expiresAfter(600));
        sleep(3);
        $directory = $this->directory . '/symfony-cache/my-api';

        $run('another-name');
        $this->assertSame(2, $this->files($directory), 'another name removes nothing');

        $run('my-api');
        $this->assertSame(1, $this->files($directory));
        $this->assertSame(5, $cache->getItem('live')->get()[0]);
    }
}
