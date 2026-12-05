
<?php
header('Content-Type: text/plain; charset=UTF-8');

echo "BEFORE: ";
var_export(ini_get('log_errors'));
echo "\n";

$result = ini_set('log_errors', '1');

echo "INI_SET RESULT: ";
var_export($result);
echo "\n";

echo "AFTER: ";
var_export(ini_get('log_errors'));
echo "\n";

$logPath = __DIR__ . '/diagnostic_php_error.log';

$result = ini_set('error_log', $logPath);

echo "ERROR_LOG SET RESULT: ";
var_export($result);
echo "\n";

echo "ERROR_LOG PATH: ";
var_export(ini_get('error_log'));
echo "\n";

error_log("DIAGNOSTIC TEST " . date('Y-m-d H:i:s'));

echo "TEST COMPLETED\n";
