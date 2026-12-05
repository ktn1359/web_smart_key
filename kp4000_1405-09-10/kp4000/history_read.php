<?php

header('Content-Type: text/html; charset=UTF-8');

require_once __DIR__ . '/config.php';

try {

    if (!defined('DB_FILE') || !is_file(DB_FILE)) {
        throw new RuntimeException('DATABASE_FILE_NOT_FOUND');
    }

    $pdo = new PDO(
        'sqlite:' . DB_FILE,
        null,
        null,
        array(
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC
        )
    );

    // جلوگیری از هرگونه تغییر در دیتابیس
    $pdo->exec('PRAGMA query_only = ON');
    $pdo->exec('PRAGMA busy_timeout = 5000');

    $sql = "
        SELECT
            id,
            mac,
            event_time,
            source,
            changed_fields_json,
            old_values_json,
            new_values_json,
            old_ip,
            new_ip
        FROM device_history
        ORDER BY id DESC
        LIMIT 10
    ";

    $rows = $pdo->query($sql)->fetchAll();

    echo '<h2>Last 10 Device History Records</h2>';
    echo '<pre>';

    foreach ($rows as $row) {

        echo "----------------------------------------\n";

        foreach ($row as $key => $value) {

            if ($key === 'event_time' && is_numeric($value)) {
                $value = date(
                    'Y-m-d H:i:s',
                    (int)$value
                );
            }

            echo $key . ":\n";

            if (is_string($value)) {
                $decoded = json_decode($value, true);

                if (json_last_error() === JSON_ERROR_NONE) {
                    $value = json_encode(
                        $decoded,
                        JSON_PRETTY_PRINT |
                        JSON_UNESCAPED_UNICODE
                    );
                }
            }

            echo htmlspecialchars(
                (string)$value,
                ENT_QUOTES,
                'UTF-8'
            );

            echo "\n\n";
        }
    }

    echo '</pre>';

    echo '<p>RECORD_COUNT: ' . count($rows) . '</p>';

} catch (Throwable $e) {

    http_response_code(500);

    echo 'READ_ERROR: ';
    echo htmlspecialchars(
        $e->getMessage(),
        ENT_QUOTES,
        'UTF-8'
    );
}