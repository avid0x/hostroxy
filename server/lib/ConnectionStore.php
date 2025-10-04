<?php
class ConnectionStore
{
    private array $config;
    private Logger $logger;
    private string $path;

    public function __construct(array $config, Logger $logger)
    {
        $this->config = $config;
        $this->logger = $logger;
        $this->path = rtrim($config['storage_path'], '/\\') . '/connections';
        if (!is_dir($this->path) && !@mkdir($this->path, 0770, true) && !is_dir($this->path)) {
            $logger->error('Unable to create connection directory', ['path' => $this->path]);
            throw new RuntimeException('connection storage unavailable');
        }
    }

    public function create(string $sessionId, array $metadata): array
    {
        $connectionId = bin2hex(random_bytes(16));
        $dir = $this->dir($sessionId, $connectionId);
        if (!is_dir($dir) && !@mkdir($dir, 0770, true) && !is_dir($dir)) {
            $this->logger->error('Unable to create connection bucket', ['dir' => $dir]);
            throw new RuntimeException('connection bucket unavailable');
        }
        $record = array_merge($metadata, [
            'id' => $connectionId,
            'session_id' => $sessionId,
            'created_at' => time(),
            'queue_path' => $dir . '/queue.out',
            'lock_path' => $dir . '/queue.lock',
            'state' => 'new',
        ]);
        $this->persistMeta($dir, $record);
        if (!is_file($record['queue_path']) && @touch($record['queue_path']) === false) {
            $this->logger->error('Unable to create queue file', ['file' => $record['queue_path']]);
            throw new RuntimeException('unable to create queue file');
        }
        return $record;
}

    public function get(string $sessionId, string $connectionId): ?array
    {
        $dir = $this->dir($sessionId, $connectionId);
        $file = $dir . '/meta.json';
        if (!is_file($file)) {
            return null;
        }
        return $this->readMeta($file);
    }

    public function update(string $sessionId, string $connectionId, array $changes): ?array
    {
        $record = $this->get($sessionId, $connectionId);
        if (!$record) {
            return null;
        }
        $record = array_merge($record, $changes);
        $dir = $this->dir($sessionId, $connectionId);
        $this->persistMeta($dir, $record);
        return $record;
    }

    public function delete(string $sessionId, string $connectionId): void
    {
        $dir = $this->dir($sessionId, $connectionId);
        if (!is_dir($dir)) {
            return;
        }
        $iterator = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($dir, RecursiveDirectoryIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($iterator as $file) {
            if ($file->isDir()) {
                @rmdir($file->getRealPath());
            } else {
                @unlink($file->getRealPath());
            }
        }
        @rmdir($dir);
    }

    public function queuePath(string $sessionId, string $connectionId): string
    {
        return $this->dir($sessionId, $connectionId) . '/queue.out';
    }

    public function lockPath(string $sessionId, string $connectionId): string
    {
        return $this->dir($sessionId, $connectionId) . '/queue.lock';
    }

    public function deleteAllForSession(string $sessionId): void
    {
        if (!is_dir($this->path)) {
            return;
        }
        $prefix = $sessionId . '_';
        $length = strlen($prefix);
        foreach (new DirectoryIterator($this->path) as $entry) {
            if ($entry->isDot() || !$entry->isDir()) {
                continue;
            }
            $name = $entry->getFilename();
            if (strncmp($name, $prefix, $length) !== 0) {
                continue;
            }
            $connectionId = substr($name, $length);
            $this->delete($sessionId, $connectionId);
        }
    }

    private function dir(string $sessionId, string $connectionId): string
    {
        return $this->path . '/' . $sessionId . '_' . $connectionId;
    }

    private function persistMeta(string $dir, array $record): void
    {
        $file = $dir . '/meta.json';
        $encoded = json_encode($record);
        if ($encoded === false) {
            $this->logger->error('Unable to encode connection metadata', [
                'dir' => $dir,
            ]);
            throw new RuntimeException('unable to persist connection metadata');
        }
        $fh = @fopen($file, 'cb');
        if (!$fh) {
            $this->logger->error('Unable to open connection metadata file', ['file' => $file]);
            throw new RuntimeException('unable to persist connection metadata');
        }
        try {
            if (!flock($fh, LOCK_EX)) {
                throw new RuntimeException('lock');
            }
            if (!ftruncate($fh, 0)) {
                throw new RuntimeException('truncate');
            }
            $written = fwrite($fh, $encoded);
            if ($written === false || $written < strlen($encoded)) {
                throw new RuntimeException('write');
            }
            fflush($fh);
            flock($fh, LOCK_UN);
        } catch (Throwable $e) {
            flock($fh, LOCK_UN);
            fclose($fh);
            $this->logger->error('Unable to write connection metadata', [
                'file' => $file,
                'error' => $e->getMessage(),
            ]);
            throw new RuntimeException('unable to persist connection metadata');
        }
        fclose($fh);
    }

    private function readMeta(string $file): ?array
    {
        $fh = @fopen($file, 'rb');
        if (!$fh) {
            return null;
        }
        try {
            if (!flock($fh, LOCK_SH)) {
                throw new RuntimeException('lock');
            }
            $contents = stream_get_contents($fh);
            flock($fh, LOCK_UN);
        } catch (Throwable $e) {
            flock($fh, LOCK_UN);
            fclose($fh);
            return null;
        }
        fclose($fh);
        if ($contents === false || $contents === '') {
            return null;
        }
        $data = json_decode($contents, true);
        return is_array($data) ? $data : null;
    }
}
