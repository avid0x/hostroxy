<?php
function json_response(array $payload, int $status = 200): void
{
    if (!headers_sent()) {
        http_response_code($status);
        header('Content-Type: application/json');
        header('Cache-Control: no-store, no-cache, must-revalidate');
    }
    echo json_encode($payload, JSON_UNESCAPED_SLASHES);
}

function fail_safe_exit(int $code = 0): void
{
    if (function_exists('fastcgi_finish_request')) {
        fastcgi_finish_request();
    } elseif (function_exists('litespeed_finish_request')) {
        litespeed_finish_request();
    } else {
        flush();
        if (ob_get_length() !== false) {
            @ob_end_flush();
        }
    }
    exit($code);
}

function close(string $message = ''): bool
{
    if (headers_sent()) {
        return false;
    }
    while (ob_get_level() > 0) {
        ob_end_clean();
    }
    header('Connection: close');
    ignore_user_abort(true);
    ob_start();
    echo $message;
    $size = ob_get_length();
    header("Content-Length: {$size}");
    header('Content-Type: application/json');
    ob_end_flush();
    flush();
    if (function_exists('litespeed_finish_request')) {
        litespeed_finish_request();
    }
    if (function_exists('fastcgi_finish_request')) {
        fastcgi_finish_request();
    }
    return true;
}
