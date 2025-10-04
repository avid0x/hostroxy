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
$connectionId = $headers['X-Proxy-Connection'] ?? $headers['x-proxy-connection'] ?? null;

if (!$sessionId || !$flag || !$timestampHeader || !$connectionId) {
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

$connectionStore->delete($sessionId, $connectionId);
$sessionStore->touch($sessionId);
$logger->info('Connection closed by client', ['session' => $sessionId, 'connection' => $connectionId]);

json_response(['status' => 'closed']);
fail_safe_exit(0);
