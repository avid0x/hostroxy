<?php
\error_reporting(E_ALL);
\ini_set('display_errors', '0');

$config = require __DIR__ . '/config.php';

require_once __DIR__ . '/lib/Helpers.php';
require_once __DIR__ . '/lib/Logger.php';
require_once __DIR__ . '/lib/Crypto.php';
require_once __DIR__ . '/lib/SessionStore.php';
require_once __DIR__ . '/lib/ConnectionStore.php';
require_once __DIR__ . '/lib/Queue.php';

$logger = new Logger($config['log_file']);
$sessionStore = new SessionStore($config, $logger);
$connectionStore = new ConnectionStore($config, $logger);
