<?php
return [
    'shared_secret' => 'secret',
    'handshake_tolerance' => 30, // seconds
    'session_ttl' => 300, // seconds
    'log_file' => getenv('HOSTROXY_LOG_FILE') ?: __DIR__ . '/logs/server.log',
    'storage_path' => (function () {
        $custom = getenv('HOSTROXY_STORAGE_PATH');
        if ($custom) {
            return rtrim($custom, '/\\');
        }
        return __DIR__ . '/storage';
    })(),
    'rsa_bits' => 2048,
    'chunk_size' => 16384,
    'heartbeat_interval' => 15,
    'queue_poll_interval' => 0.2,
    'max_queue_backlog' => 10485760,
    'shutdown_grace' => 5,
    'socket_connect_timeout' => 10,
    'socket_read_timeout' => 10,
];
