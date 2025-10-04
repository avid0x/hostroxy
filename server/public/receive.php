<?php
require_once __DIR__ . '/../bootstrap.php';

if (strtoupper($_SERVER['REQUEST_METHOD']) !== 'GET') {
    http_response_code(404);
    exit;
}

$headers = function_exists('getallheaders') ? getallheaders() : [];
$sessionId = $_GET['session'] ?? ($headers['X-Proxy-Session'] ?? $headers['x-proxy-session'] ?? null);
$connectionId = $_GET['connection'] ?? ($headers['X-Proxy-Connection'] ?? $headers['x-proxy-connection'] ?? null);
$flag = $headers['X-Proxy-Flag'] ?? $headers['x-proxy-flag'] ?? null;
$timestampHeader = $headers['X-Proxy-Timestamp'] ?? $headers['x-proxy-timestamp'] ?? null;

if (!$sessionId || !$connectionId || !$flag || !$timestampHeader) {
    http_response_code(404);
    exit;
}

$timestamp = (int)$timestampHeader;
$session = $sessionStore->get($sessionId);
if (!$session) {
    json_response(['error' => 'invalid_session'], 401);
    fail_safe_exit(0);
}

if (!Crypto::verifyFlag($flag, $session['id'], $timestamp, $config['shared_secret'], $config['handshake_tolerance'])) {
    json_response(['error' => 'auth_failed'], 401);
    fail_safe_exit(0);
}

$connection = $connectionStore->get($sessionId, $connectionId);
if (!$connection) {
    json_response(['error' => 'invalid_connection'], 404);
    fail_safe_exit(0);
}

$channelKey = base64_decode($connection['channel_key'], true);
if ($channelKey === false) {
    json_response(['error' => 'channel_key_lost'], 500);
    fail_safe_exit(0);
}

$logger->info('Starting receive stream', ['session' => $sessionId, 'connection' => $connectionId]);
set_time_limit(0);

header('Content-Type: text/event-stream');
header('Cache-Control: no-cache');
header('Connection: keep-alive');
header('X-Accel-Buffering: no');
if (function_exists('ini_set')) {
    @ini_set('output_buffering', '0');
    @ini_set('zlib.output_compression', '0');
}
while (ob_get_level() > 0) {
    ob_end_flush();
}
ob_implicit_flush(true);

$flushOutput = static function (): void {
    if (function_exists('ob_get_level') && ob_get_level() > 0) {
        @ob_flush();
    }
    flush();
};

echo ':' . str_repeat(' ', 2048) . "\n\n";
$flushOutput();

$queue = new Queue($connection['queue_path'], $connection['lock_path'], $logger);
$target = sprintf('%s://%s:%d', $connection['protocol'], $connection['target_host'], $connection['target_port']);
$remote = @stream_socket_client($target, $errno, $errstr, $config['socket_connect_timeout']);
if (!$remote) {
    echo "event: error\n";
    echo 'data: ' . json_encode(['message' => 'connect_failed', 'code' => $errno]) . "\n\n";
    $flushOutput();
    $queue->acknowledge();
    $connectionStore->delete($sessionId, $connectionId);
    $sessionStore->touch($sessionId);
    fail_safe_exit(0);
}
stream_set_blocking($remote, false);

$keyS2C = hash('sha256', $channelKey . 's2c', true);
$lastHeartbeat = microtime(true);
$shutdownAt = time() + $config['session_ttl'] + $config['shutdown_grace'];
$lastSessionTouch = time();
$touchInterval = max(5, (int)($config['queue_poll_interval'] * 10));

$maybeTouchSession = static function () use ($sessionStore, $sessionId, &$lastSessionTouch, $touchInterval) {
    $now = time();
    if (($now - $lastSessionTouch) < $touchInterval) {
        return;
    }
    $sessionStore->touch($sessionId);
    $lastSessionTouch = $now;
};

$sendHeartbeat = function () use (&$lastHeartbeat, $flushOutput, $maybeTouchSession) {
    echo "event: ping\n";
    echo 'data: ' . json_encode(['ts' => microtime(true)]) . "\n\n";
    $flushOutput();
    $lastHeartbeat = microtime(true);
    $maybeTouchSession();
};

echo "event: ready\n";
echo 'data: ' . json_encode(['message' => 'ready']) . "\n\n";
$flushOutput();
$maybeTouchSession();

while (true) {
    if (time() > $shutdownAt) {
        echo "event: close\n";
        echo 'data: ' . json_encode(['reason' => 'timeout']) . "\n\n";
        $flushOutput();
        $maybeTouchSession();
        $logger->warning('Receive loop timeout', ['session' => $sessionId, 'connection' => $connectionId]);
        break;
    }

    // Push pending upstream data to remote target.
    $pending = $queue->readNew();
    $hadPending = !empty($pending);
    foreach ($pending as $job) {
        $jobData = json_decode($job, true);
        if (!$jobData || ($jobData['type'] ?? '') !== 'data') {
            continue;
        }
        $payload = base64_decode($jobData['payload'] ?? '', true);
        if ($payload === false || $payload === '') {
            continue;
        }

        if ($connection['protocol'] === 'udp') {
            $sent = @stream_socket_sendto($remote, $payload, 0, $target);
            if ($sent === false) {
                $logger->warning('Failed to forward UDP payload', [
                    'session' => $sessionId,
                    'connection' => $connectionId,
                    'bytes' => strlen($payload),
                ]);
            }
            continue;
        }

        $length = strlen($payload);
        $offset = 0;
        $writeAttempts = 0;
        $maxAttempts = 10;
        $writeWaitUsec = max(1000, (int)($config['queue_poll_interval'] * 1_000_000));

        while ($offset < $length) {
            $chunk = substr($payload, $offset);
            $written = @fwrite($remote, $chunk);

            if ($written === false) {
                $logger->warning('Failed to write to remote socket', [
                    'session' => $sessionId,
                    'connection' => $connectionId,
                    'offset' => $offset,
                    'attempt' => $writeAttempts,
                ]);
                break;
            }

            if ($written === 0) {
                $writeAttempts++;
                if ($writeAttempts >= $maxAttempts) {
                    $logger->warning('Exceeded write retry attempts', [
                        'session' => $sessionId,
                        'connection' => $connectionId,
                        'remaining' => $length - $offset,
                    ]);
                    break;
                }
                $write = [$remote];
                $read = [];
                $except = [];
                $selected = @stream_select($read, $write, $except, 0, $writeWaitUsec);
                if ($selected === false) {
                    usleep(10000);
                }
                $logger->debug('Write yielded no progress', [
                    'session' => $sessionId,
                    'connection' => $connectionId,
                    'offset' => $offset,
                    'remaining' => $length - $offset,
                    'attempt' => $writeAttempts,
                ]);
                continue;
            }

            $offset += $written;
            $writeAttempts = 0;
            if ($offset < $length) {
                $logger->debug('Partial write to remote socket', [
                    'session' => $sessionId,
                    'connection' => $connectionId,
                    'written' => $written,
                    'offset' => $offset,
                    'remaining' => $length - $offset,
                ]);
            }
        }

        if ($offset < $length) {
            $remaining = substr($payload, $offset);
            if ($remaining !== '') {
                $logger->info('Requeueing unsent upstream bytes', [
                    'session' => $sessionId,
                    'connection' => $connectionId,
                    'bytes' => strlen($remaining),
                ]);
                try {
                    $queue->push(json_encode([
                        'type' => 'data',
                        'payload' => base64_encode($remaining),
                        'timestamp' => microtime(true),
                    ]));
                    $logger->debug('Requeued payload tail', [
                        'session' => $sessionId,
                        'connection' => $connectionId,
                        'bytes' => strlen($remaining),
                    ]);
                } catch (Throwable $e) {
                    $logger->error('Failed to requeue payload', [
                        'session' => $sessionId,
                        'connection' => $connectionId,
                        'error' => $e->getMessage(),
                    ]);
                }
            }
        }
        if ($offset >= $length) {
            $maybeTouchSession();
        }
    }

    if ($hadPending) {
        $queue->acknowledge();
        // Immediately loop to pick up any newly queued data before waiting on the remote socket.
        continue;
    }

    $queue->acknowledge();

    $read = [$remote];
    $write = null;
    $except = null;
    $waitSec = 0;
    $waitUsec = (int)($config['queue_poll_interval'] * 1_000_000);
    $selected = @stream_select($read, $write, $except, $waitSec, $waitUsec);

    if ($selected === false) {
        usleep(100000);
        continue;
    }

    if ($selected > 0 && in_array($remote, $read, true)) {
        $data = @fread($remote, $config['chunk_size']);
        if ($data === false) {
            $logger->warning('Failed to read from remote socket', ['session' => $sessionId, 'connection' => $connectionId]);
            usleep(50000);
            continue;
        }
        if ($data === '') {
            if (@feof($remote)) {
                echo "event: close\n";
                echo 'data: ' . json_encode(['reason' => 'remote_closed']) . "\n\n";
                $flushOutput();
                $logger->info('Remote target closed connection', ['session' => $sessionId, 'connection' => $connectionId]);
                break;
            }
            $logger->debug('Empty read without EOF', ['session' => $sessionId, 'connection' => $connectionId]);
            continue;
        }
        $logger->debug('Read downstream chunk', [
            'session' => $sessionId,
            'connection' => $connectionId,
            'bytes' => strlen($data),
            'preview' => bin2hex(substr($data, 0, 32)),
        ]);
        $iv = random_bytes(12);
        $cipher = openssl_encrypt($data, 'aes-256-gcm', $keyS2C, OPENSSL_RAW_DATA, $iv, $tag);
        if ($cipher === false) {
            $logger->error('Failed to encrypt downstream chunk', ['session' => $sessionId, 'connection' => $connectionId]);
            continue;
        }
        $logger->debug('Forwarding downstream chunk', ['session' => $sessionId, 'connection' => $connectionId, 'bytes' => strlen($data)]);
        echo "event: data\n";
        echo 'data: ' . json_encode([
            'iv' => base64_encode($iv),
            'tag' => base64_encode($tag),
            'cipher' => base64_encode($cipher),
            'timestamp' => microtime(true),
        ]) . "\n\n";
        $flushOutput();
        $maybeTouchSession();
    }

    if ((microtime(true) - $lastHeartbeat) > $config['heartbeat_interval']) {
        $sendHeartbeat();
    }
}

$queue->acknowledge();
$connectionStore->delete($sessionId, $connectionId);
$maybeTouchSession();
$logger->info('Receive loop ended', ['session' => $sessionId, 'connection' => $connectionId]);
@fclose($remote);
fail_safe_exit(0);
