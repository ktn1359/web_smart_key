<?php
header('Content-Type: text/plain; charset=UTF-8');

error_reporting(E_ALL);
ini_set('display_errors', '0');
ini_set('log_errors', '1');
ini_set('error_log', __DIR__ . '/wrapper_error.log');

error_log('[WRAPPER START] ' . date('Y-m-d H:i:s'));

try {

    require __DIR__ . '/test.php';

} catch (Throwable $e) {

    error_log(
        '[WRAPPER CAUGHT] Class=' . get_class($e) .
        ' Message=' . $e->getMessage() .
        ' File=' . $e->getFile() .
        ' Line=' . $e->getLine()
    );

    http_response_code(500);

    echo 'WRAPPER CAUGHT ERROR' . "\n";
    echo 'CLASS: ' . get_class($e) . "\n";
    echo 'MESSAGE: ' . $e->getMessage() . "\n";
    echo 'FILE: ' . $e->getFile() . "\n";
    echo 'LINE: ' . $e->getLine() . "\n";
}