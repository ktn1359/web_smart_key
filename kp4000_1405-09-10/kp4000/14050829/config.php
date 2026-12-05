<?php

define('ALLOW_LEGACY_POST', true);
define('BASE_DIR', __DIR__);
define('HISTORY_FILE', BASE_DIR . '/packets_history.json');
define('STATE_FILE', BASE_DIR . '/devices_state.json');
define('MAX_HISTORY', 200);

// در محیط واقعی مقدار غیرخالی و محرمانه تنظیم شود.
define('ADMIN_KEY', '');

error_reporting(E_ALL);
date_default_timezone_set('Asia/Tehran');

ini_set('display_errors', '0');
ini_set('log_errors', '1');
ini_set('error_log', BASE_DIR . '/error_log');
