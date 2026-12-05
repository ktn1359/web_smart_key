
<?php

$dbFile = __DIR__ . '/private_data/kp4000.sqlite';

if (!is_file($dbFile)) {
    exit('DATABASE FILE NOT FOUND');
}

try {
    $pdo = new PDO('sqlite:' . $dbFile);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

    // فقط خواندن؛ جلوگیری از هرگونه تغییر دیتابیس
    $pdo->exec('PRAGMA query_only = ON');
    $pdo->exec('PRAGMA busy_timeout = 5000');

    $allowedTables = ['devices', 'device_history'];

    $table = $_GET['table'] ?? 'devices';

    if (!in_array($table, $allowedTables, true)) {
        $table = 'devices';
    }

    $stmt = $pdo->query('SELECT * FROM "' . $table . '" LIMIT 100');
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

    echo '<!doctype html><html lang="en"><meta charset="utf-8">';
    echo '<meta name="viewport" content="width=device-width, initial-scale=1">';
    echo '<title>SQLite Viewer</title>';

    echo '<style>
        body{font-family:Arial;margin:20px;background:#f5f5f5}
        a{margin-right:20px}
        table{border-collapse:collapse;background:white;font-size:13px}
        th,td{border:1px solid #ccc;padding:8px;text-align:left}
        th{background:#eee}
        pre{white-space:pre-wrap;max-width:500px;margin:0}
    </style>';

    echo '<h2>SQLite Database - Read Only</h2>';
    echo '<p>Table: <b>' . htmlspecialchars($table) . '</b></p>';

    foreach ($allowedTables as $t) {
        echo '<a href="?table=' . urlencode($t) . '">' .
             htmlspecialchars($t) . '</a>';
    }

    echo '<p>Maximum 100 records</p>';

    if (!$rows) {
        echo '<p>No records found.</p>';
    } else {
        echo '<table><tr>';

        foreach (array_keys($rows[0]) as $column) {
            echo '<th>' . htmlspecialchars($column) . '</th>';
        }

        echo '</tr>';

        foreach ($rows as $row) {
            echo '<tr>';

            foreach ($row as $value) {
                echo '<td><pre>' .
                    htmlspecialchars((string)$value) .
                    '</pre></td>';
            }

            echo '</tr>';
        }

        echo '</table>';
    }

    echo '</html>';

} catch (Throwable $e) {
    http_response_code(500);
    echo 'DATABASE ERROR';
    error_log('[SQLITE_VIEW] ' . $e->getMessage());
}
