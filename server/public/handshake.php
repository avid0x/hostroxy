<?php
require_once __DIR__ . '/../bootstrap.php';

if (strtoupper($_SERVER['REQUEST_METHOD']) !== 'POST') {
    http_response_code(404);
    exit;
}

$input = file_get_contents('php://input');
$payload = json_decode($input ?: '', true);

if (!$payload || !isset($payload['nonce'], $payload['timestamp'], $payload['flag'])) {
    http_response_code(404);
    exit;
}

$nonce = (string)$payload['nonce'];
$timestamp = (int)$payload['timestamp'];
$flag = (string)$payload['flag'];

if (!Crypto::verifyFlag($flag, $nonce, $timestamp, $config['shared_secret'], $config['handshake_tolerance'])) {
    $logger->warning('Invalid handshake attempt', ['ip' => $_SERVER['REMOTE_ADDR'] ?? '']);
    http_response_code(404);
    exit;
}

$sessionStore->cleanupExpired(function (string $expiredSession) use ($connectionStore, $logger) {
    $connectionStore->deleteAllForSession($expiredSession);
    $logger->debug('Cleaned connections for expired session', ['session' => $expiredSession]);
});

try {
    [$publicKey, $privateKey] = Crypto::generateRsaKeyPair($config['rsa_bits']);
} catch (Throwable $e) {
    $logger->error('Failed to create RSA key', ['error' => $e->getMessage()]);
    json_response(['error' => 'internal_error'], 500);
    fail_safe_exit(0);
}

$envelopeNonce = Crypto::generateNonce(24);
try {
    $sealed = Crypto::encryptWithSharedSecret($publicKey, $config['shared_secret'], $envelopeNonce);
} catch (Throwable $e) {
    $logger->error('Failed to encrypt RSA key', ['error' => $e->getMessage()]);
    json_response(['error' => 'internal_error'], 500);
    fail_safe_exit(0);
}

try {
    $session = $sessionStore->create([
        'nonce' => $nonce,
        'envelope_nonce' => $envelopeNonce,
        'public_key' => $publicKey,
        'private_key' => $privateKey,
        'client_ip' => $_SERVER['REMOTE_ADDR'] ?? null,
    ]);
} catch (Throwable $e) {
    $logger->error('Failed to create session', ['error' => $e->getMessage()]);
    json_response(['error' => 'internal_error'], 500);
    fail_safe_exit(0);
}

$logger->info('Handshake established', ['session' => $session['id'], 'ip' => $_SERVER['REMOTE_ADDR'] ?? '']);

$reply = [
    'session_id' => $session['id'],
    'expires_in' => $config['session_ttl'],
    'timestamp' => time(),
    'nonce' => $envelopeNonce,
    'rsa_envelope' => $sealed,
];

json_response($reply, 200);
fail_safe_exit(0);
