<?php
require_once __DIR__ . '/../bootstrap.php';

if (strtoupper($_SERVER['REQUEST_METHOD']) !== 'POST') {
    http_response_code(404);
    exit;
}

$headers = function_exists('getallheaders') ? getallheaders() : [];
$sessionId = $headers['X-Proxy-Session'] ?? $headers['x-proxy-session'] ?? null;
$flag = $headers['X-Proxy-Flag'] ?? $headers['x-proxy-flag'] ?? null;
$timestampHeader = $headers['X-Proxy-Timestamp'] ?? $headers['x-proxy-timestamp'] ?? null;

if (!$sessionId || !$flag || !$timestampHeader) {
    http_response_code(404);
    exit;
}

$timestamp = (int)$timestampHeader;
$session = $sessionStore->get($sessionId);
if (!$session) {
    $logger->warning('Unknown session on create_connection', ['session' => $sessionId]);
    $response = ['error' => 'invalid_session'];
    if (getenv('HOSTROXY_DEBUG')) {
        $response['debug'] = [
            'session' => $sessionId,
            'storage_path' => $config['storage_path'],
        ];
    }
    json_response($response, 401);
    fail_safe_exit(0);
}

if (!Crypto::verifyFlag($flag, $session['id'], $timestamp, $config['shared_secret'], $config['handshake_tolerance'])) {
    $logger->warning('Invalid flag on create_connection', ['session' => $sessionId]);
    json_response(['error' => 'auth_failed'], 401);
    fail_safe_exit(0);
}

$input = file_get_contents('php://input');
$payload = json_decode($input ?: '', true);
if (!$payload || !isset($payload['payload'])) {
    json_response(['error' => 'bad_request'], 400);
    fail_safe_exit(0);
}

try {
    $decoded = Crypto::rsaDecrypt($payload['payload'], $session['private_key']);
    $data = json_decode($decoded, true, flags: JSON_THROW_ON_ERROR);
} catch (Throwable $e) {
    $logger->warning('RSA decode failed', ['session' => $sessionId, 'error' => $e->getMessage()]);
    json_response(['error' => 'decrypt_failed'], 400);
    fail_safe_exit(0);
}

$targetHost = $data['target_host'] ?? null;
$targetPort = isset($data['target_port']) ? (int)$data['target_port'] : null;
$protocol = strtolower($data['protocol'] ?? 'tcp');
$channelKey = $data['channel_key'] ?? null;

if (!$targetHost || !$targetPort || $targetPort <= 0 || $targetPort > 65535) {
    json_response(['error' => 'invalid_target'], 400);
    fail_safe_exit(0);
}

if (!in_array($protocol, ['tcp', 'udp'], true)) {
    json_response(['error' => 'invalid_protocol'], 400);
    fail_safe_exit(0);
}

if (!$channelKey || base64_decode($channelKey, true) === false) {
    json_response(['error' => 'invalid_channel_key'], 400);
    fail_safe_exit(0);
}

$connection = $connectionStore->create($sessionId, [
    'target_host' => $targetHost,
    'target_port' => $targetPort,
    'protocol' => $protocol,
    'requested_keepalive' => !empty($data['keepalive']),
    'channel_key' => $channelKey,
]);

$sessionStore->touch($sessionId);

$logger->info('Connection created', [
    'session' => $sessionId,
    'connection' => $connection['id'],
    'protocol' => $protocol,
    'target' => $targetHost . ':' . $targetPort,
]);

json_response([
    'connection_id' => $connection['id'],
]);
fail_safe_exit(0);
