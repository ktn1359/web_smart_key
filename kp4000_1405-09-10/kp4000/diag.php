<?php
header('Content-Type: text/plain; charset=UTF-8');

$keys = [
    'auto_prepend_file',
    'auto_append_file',
    'output_buffering',
    'output_handler',
    'zlib.output_compression',
    'user_ini.filename'
];

foreach ($keys as $key) {
    echo $key . '=' . ini_get($key) . "\n";
}

echo "\n--- INCLUDED FILES ---\n";
foreach (get_included_files() as $file) {
    echo $file . "\n";
}