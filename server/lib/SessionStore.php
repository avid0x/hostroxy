<?php
class SessionStore
{
    private array $config;
    private Logger $logger;
    private string $path;

    public function __construct(array $config, Logger $logger)
    {
        $this->config = $config;
        $this->logger = $logger;
        $this->path = rtrim($config['storage_path'], '/\\') . '/sessions';
        if (!is_dir($this->path) && !@mkdir($this->path, 0770, true) && !is_dir($this->path)) {
            $logger->error('Unable to create session directory', ['path' => $this->path]);
            throw new RuntimeException('session storage unavailable');
        }
    }

    public function create(array $data): array
    {
        $sessionId = bin2hex(random_bytes(16));
        $now = time();
        $record = array_merge($data, [
            'id' => $sessionId,
            'created_at' => $now,
            'expires_at' => $now + $this->config['session_ttl'],
        ]);
        $this->persist($sessionId, $record);
        return $record;
    }

    public function get(string $sessionId): ?array
    {
        $file = $this->path . '/' . $sessionId . '.json';
        if (!is_file($file)) {
            return null;
        }
        $payload = $this->read($file);
        if (!$payload || !isset($payload['expires_at'])) {
            return null;
        }
        if ($payload['expires_at'] < time()) {
            $this->delete($sessionId);
            return null;
        }
        return $payload;
    }

    public function touch(string $sessionId): void
    {
        $record = $this->get($sessionId);
        if (!$record) {
            return;
        }
        $record['expires_at'] = time() + $this->config['session_ttl'];
        $this->persist($sessionId, $record);
    }

    public function update(string $sessionId, array $changes): ?array
    {
        $record = $this->get($sessionId);
        if (!$record) {
            return null;
        }
        $record = array_merge($record, $changes);
        $this->persist($sessionId, $record);
        return $record;
    }

    public function delete(string $sessionId): void
    {
        $file = $this->path . '/' . $sessionId . '.json';
        if (is_file($file)) {
            @unlink($file);
        }
    }

    public function cleanupExpired(?callable $onDelete = null): void
    {
        if (!is_dir($this->path)) {
            return;
        }
        $now = time();
        foreach (new DirectoryIterator($this->path) as $entry) {
            if ($entry->isDot() || !$entry->isFile()) {
                continue;
            }
            $payload = $this->read($entry->getPathname());
            if (!$payload || ($payload['expires_at'] ?? $now) >= $now) {
                continue;
            }
            $sessionId = $payload['id'] ?? $entry->getBasename('.json');
            @unlink($entry->getPathname());
            if ($onDelete) {
                try {
                    $onDelete($sessionId);
                } catch (Throwable $e) {
                    $this->logger->warning('Session cleanup hook failed', [
                        'session' => $sessionId,
                        'error' => $e->getMessage(),
                    ]);
                }
            }
            $this->logger->debug('Pruned expired session', ['session' => $sessionId]);
        }
    }

    private function persist(string $sessionId, array $record): void
    {
        $file = $this->path . '/' . $sessionId . '.json';
        $dir = dirname($file);
        if (!is_dir($dir) && !@mkdir($dir, 0770, true) && !is_dir($dir)) {
            $this->logger->error('Unable to create session directory', ['dir' => $dir]);
            throw new RuntimeException('session directory unavailable');
        }
        $encoded = json_encode($record);
        if ($encoded === false) {
            $this->logger->error('Unable to encode session record', ['session' => $sessionId]);
            throw new RuntimeException('unable to persist session');
        }
        $fh = @fopen($file, 'cb');
        if (!$fh) {
            $this->logger->error('Unable to open session file', ['file' => $file]);
            throw new RuntimeException('unable to persist session');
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
            $this->logger->error('Unable to write session file', [
                'file' => $file,
                'error' => $e->getMessage(),
            ]);
            throw new RuntimeException('unable to persist session');
        }
        fclose($fh);
}

    private function read(string $file): ?array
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
        $payload = json_decode($contents, true);
        return is_array($payload) ? $payload : null;
    }
}
