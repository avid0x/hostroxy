<?php
class Queue
{
    private string $file;
    private string $lock;
    private Logger $logger;
    private int $cursor = 0;
    private bool $dirty = false;

    public function __construct(string $file, string $lock, Logger $logger)
    {
        $this->file = $file;
        $this->lock = $lock;
        $this->logger = $logger;
        if (!is_file($this->file)) {
            touch($this->file);
        }
    }

    public function push(string $payload): void
    {
        $fh = fopen($this->file, 'ab');
        if (!$fh) {
            throw new RuntimeException('Unable to open queue file');
        }
        if (!flock($fh, LOCK_EX)) {
            fclose($fh);
            throw new RuntimeException('Unable to lock queue file');
        }
        fwrite($fh, $payload . "\n");
        fflush($fh);
        flock($fh, LOCK_UN);
        fclose($fh);
        $this->logger->debug('Queue push', ['path' => $this->file, 'bytes' => strlen($payload)]);
    }

    public function readNew(): array
    {
        clearstatcache(true, $this->file);
        $size = filesize($this->file);
        if ($size !== false && $size < $this->cursor) {
            $this->logger->debug('Queue cursor rewind after shrink', ['path' => $this->file, 'size' => $size, 'cursor' => $this->cursor]);
            $this->cursor = 0;
        }
        $fh = fopen($this->file, 'rb');
        if (!$fh) {
            throw new RuntimeException('Unable to read queue file');
        }
        if ($this->cursor > 0) {
            fseek($fh, $this->cursor);
        }
        $buffer = stream_get_contents($fh);
        fclose($fh);

        if ($buffer === false || $buffer === '') {
            return [];
        }

        $lastNewline = strrpos($buffer, "\n");
        if ($lastNewline === false) {
            // Incomplete line; wait for the next read when the writer finishes.
            return [];
        }

        $consumable = substr($buffer, 0, $lastNewline + 1);
        $this->cursor += strlen($consumable);

        $items = [];
        foreach (explode("\n", $consumable) as $line) {
            $line = rtrim($line, "\r\n");
            if ($line === '') {
                continue;
            }
            $items[] = $line;
        }

        if ($items) {
            $this->dirty = true;
            $this->logger->debug('Queue read', ['path' => $this->file, 'count' => count($items)]);
        }
        return $items;
    }

    public function reset(): void
    {
        $this->cursor = 0;
        $this->dirty = false;
    }

    public function truncateIfNeeded(int $maxSize): void
    {
        clearstatcache(true, $this->file);
        $size = filesize($this->file);
        if ($size === false || $size < $maxSize) {
            return;
        }
        $fh = fopen($this->file, 'cb');
        if (!$fh) {
            return;
        }
        if (flock($fh, LOCK_EX)) {
            ftruncate($fh, 0);
            fflush($fh);
            flock($fh, LOCK_UN);
        }
        fclose($fh);
        $this->cursor = 0;
        $this->dirty = false;
    }

    public function acknowledge(): void
    {
        if ($this->cursor === 0 || !$this->dirty) {
            return;
        }
        $fh = fopen($this->file, 'c+b');
        if (!$fh) {
            return;
        }
        if (!flock($fh, LOCK_EX)) {
            fclose($fh);
            return;
        }
        $remaining = '';
        if ($this->cursor > 0) {
            if (fseek($fh, $this->cursor) === 0) {
                $buffer = stream_get_contents($fh);
                if ($buffer !== false) {
                    $remaining = $buffer;
                }
            }
            ftruncate($fh, 0);
            rewind($fh);
            if ($remaining !== '') {
                fwrite($fh, $remaining);
            }
            fflush($fh);
        }
        flock($fh, LOCK_UN);
        fclose($fh);
        $this->cursor = 0;
        $this->dirty = false;
        if ($remaining !== '') {
            $this->logger->debug('Queue compacted', ['path' => $this->file, 'remaining_bytes' => strlen($remaining)]);
        } else {
            $this->logger->debug('Queue compacted', ['path' => $this->file, 'remaining_bytes' => 0]);
        }
    }
}
