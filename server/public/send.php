<?php
require_once __DIR__ . '/../bootstrap.php';

$method = strtoupper($_SERVER['REQUEST_METHOD']);
if (!in_array($method, ['POST', 'PUT'], true)) {
    http_response_code(404);
    exit;
}

$headers = function_exists('getallheaders') ? getallheaders() : [];
$sessionId = $headers['X-Proxy-Session'] ?? $headers['x-proxy-session'] ?? null;
$flag = $headers['X-Proxy-Flag'] ?? $headers['x-proxy-flag'] ?? null;
$timestampHeader = $headers['X-Proxy-Timestamp'] ?? $headers['x-proxy-timestamp'] ?? null;
$connectionId = $headers['X-Proxy-Connection'] ?? $headers['x-proxy-connection'] ?? null;

if (!$sessionId || !$flag || !$timestampHeader || !$connectionId) {
    http_response_code(404);
    exit;
}

$timestamp = (int)$timestampHeader;
$session = $sessionStore->get($sessionId);
if (!$session) {
    close(json_encode(['error' => 'invalid_session']));
    fail_safe_exit(0);
}

if (!Crypto::verifyFlag($flag, $session['id'], $timestamp, $config['shared_secret'], $config['handshake_tolerance'])) {
    close(json_encode(['error' => 'auth_failed']));
    fail_safe_exit(0);
}

$connection = $connectionStore->get($sessionId, $connectionId);
if (!$connection) {
    close(json_encode(['error' => 'invalid_connection']));
    fail_safe_exit(0);
}

$channelKey = base64_decode($connection['channel_key'], true);
if ($channelKey === false) {
    close(json_encode(['error' => 'channel_key_lost']));
    fail_safe_exit(0);
}

$input = file_get_contents('php://input');
$payload = json_decode($input ?: '', true);
if (!$payload || !isset($payload['messages']) || !is_array($payload['messages'])) {
    close(json_encode(['error' => 'bad_request']));
    fail_safe_exit(0);
}
$messageSummaries = [];
$decodedMessages = [];
foreach ($payload['messages'] as $index => $message) {
    $cipherB64 = $message['cipher'] ?? '';
    $ivB64 = $message['iv'] ?? '';
    $tagB64 = $message['tag'] ?? '';
    $cipherRaw = base64_decode($cipherB64, true);
    $ivRaw = base64_decode($ivB64, true);
    $tagRaw = base64_decode($tagB64, true);
    $valid = $cipherRaw !== false && $ivRaw !== false && $tagRaw !== false;
    $messageSummaries[] = [
        'index' => $index,
        'cipher_len' => $cipherRaw !== false ? strlen($cipherRaw) : null,
        'iv_len' => $ivRaw !== false ? strlen($ivRaw) : null,
        'tag_len' => $tagRaw !== false ? strlen($tagRaw) : null,
        'valid' => $valid,
    ];
    $decodedMessages[] = [
        'cipher' => $cipherRaw,
        'iv' => $ivRaw,
        'tag' => $tagRaw,
        'raw' => $message,
        'valid' => $valid,
    ];
}
$logger->debug('send.php payload', [
    'session' => $sessionId,
    'connection' => $connectionId,
    'message_count' => count($payload['messages']),
    'close' => !empty($payload['close']),
    'messages' => $messageSummaries,
]);

$key = hash('sha256', $channelKey . 'c2s', true);
$queue = new Queue($connection['queue_path'], $connection['lock_path'], $logger);
$count = 0;
foreach ($decodedMessages as $index => $entry) {
    if (!$entry['valid']) {
        $logger->warning('Rejecting upstream chunk with invalid encoding', [
            'session' => $sessionId,
            'connection' => $connectionId,
            'index' => $index,
        ]);
        continue;
    }
    $plain = openssl_decrypt($entry['cipher'], 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $entry['iv'], $entry['tag']);
    if ($plain === false) {
        $logger->warning('Failed to decrypt upstream chunk', ['session' => $sessionId, 'connection' => $connectionId]);
        continue;
    }
    $logger->debug('Decrypted upstream chunk', [
        'session' => $sessionId,
        'connection' => $connectionId,
        'index' => $index,
        'bytes' => strlen($plain),
    ]);
    $logger->debug('Upstream chunk', [
        'session' => $sessionId,
        'connection' => $connectionId,
        'bytes' => strlen($plain),
        'preview' => bin2hex(substr($plain, 0, 16)),
    ]);
    $queue->push(json_encode([
        'type' => 'data',
        'payload' => base64_encode($plain),
        'timestamp' => microtime(true),
    ]));
    $count++;
}

$queue->truncateIfNeeded($config['max_queue_backlog']);

if (!empty($payload['close'])) {
    $connectionStore->update($sessionId, $connectionId, ['state' => 'closing']);
}

$sessionStore->touch($sessionId);
$logger->info('Queued upstream data', ['session' => $sessionId, 'connection' => $connectionId, 'chunks' => $count]);

close(json_encode([
    'accepted' => $count,
    'close' => !empty($payload['close']),
]));
fail_safe_exit(0);
