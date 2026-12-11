<?php
declare(strict_types=1);

require_once __DIR__ . '/../kp4000/database.php';

function site_db(): PDO
{
    $db = app_db();

    if (!$db instanceof PDO) {
        throw new RuntimeException('DATABASE_CONNECTION_FAILED');
    }

    return $db;
}

// Compatibility for existing authentication pages.
function auth_db(): PDO
{
    return site_db();
}
