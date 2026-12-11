<?php
declare(strict_types=1);

require_once __DIR__ . '/common.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');

if (empty($_SESSION['user_id'])) {
    http_response_code(401);

    echo json_encode(
        ['ok' => false, 'error' => 'unauthorized'],
        JSON_UNESCAPED_UNICODE
    );

    exit;
}

echo json_encode(
    ['ok' => true],
    JSON_UNESCAPED_UNICODE
);
