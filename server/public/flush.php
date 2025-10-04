<?php
require_once __DIR__ . '/../bootstrap.php';

if (strtoupper($_SERVER['REQUEST_METHOD']) !== 'POST') {
    http_response_code(404);
    exit;
}

$payload = json_decode(file_get_contents('php://input') ?: '', true);
if (!$payload || !isset($payload['nonce'], $payload['timestamp'], $payload['flag'])) {
    http_response_code(404);
    exit;
}

$nonce = (string)$payload['nonce'];
$timestamp = (int)$payload['timestamp'];
$flag = (string)$payload['flag'];

if (!Crypto::verifyFlag($flag, $nonce, $timestamp, $config['shared_secret'], $config['handshake_tolerance'])) {
    http_response_code(404);
    exit;
}

if (($payload['confirm'] ?? '') !== 'flush') {
    json_response(['error' => 'confirmation_required'], 400);
    fail_safe_exit(0);
}

$storageRoot = rtrim($config['storage_path'], '/\\');
$targets = [
    $storageRoot . '/sessions',
    $storageRoot . '/connections',
];

$errors = [];

$wipeDir = function (string $directory) use (&$errors): void {
    if (!is_dir($directory)) {
        return;
    }
    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($directory, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($iterator as $item) {
        $path = $item->getPathname();
        if ($item->isDir()) {
            if (!@rmdir($path)) {
                $errors[] = "unable to remove directory {$path}";
            }
        } else {
            if (!@unlink($path)) {
                $errors[] = "unable to remove file {$path}";
            }
        }
    }
    if (!@rmdir($directory)) {
        $errors[] = "unable to remove directory {$directory}";
    }
};

foreach ($targets as $dir) {
    $wipeDir($dir);
    if (!@mkdir($dir, 0770, true) && !is_dir($dir)) {
        $errors[] = "unable to recreate directory {$dir}";
    }
}

if (is_file($config['log_file'])) {
    if (@file_put_contents($config['log_file'], '') === false) {
        $errors[] = 'unable to truncate log file';
    }
}

if ($errors) {
    $logger->warning('Flush completed with warnings', ['errors' => $errors]);
    json_response(['status' => 'completed_with_warnings', 'errors' => $errors]);
    fail_safe_exit(0);
}

$logger->info('System flush executed');

json_response([
    'status' => 'ok',
    'timestamp' => time(),
]);
fail_safe_exit(0);
