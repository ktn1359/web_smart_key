<?php
declare(strict_types=1);

require_once __DIR__ . '/db.php';

if (session_status() !== PHP_SESSION_ACTIVE) {
    session_name('NETIO_USER_SESSID');
    ini_set('session.use_strict_mode', '1');
    session_start();
}

function e($v): string
{
    return htmlspecialchars(
        (string)$v,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
}

function csrf(): string
{
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }

    return $_SESSION['csrf'];
}

function csrf_check(): void
{
    if (!hash_equals(
        csrf(),
        (string)($_POST['csrf'] ?? '')
    )) {
        http_response_code(400);
        exit('درخواست نامعتبر است.');
    }
}

function require_login(): void
{
    if (empty($_SESSION['user_id'])) {
        header('Location: index.php');
        exit;
    }
}

function user_db(): PDO
{
    return site_db();
}

function page(string $title, string $body): void
{
    echo '<!doctype html><html lang="fa" dir="rtl">
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>' . e($title) . '</title>
    <style>
    body{font:16px sans-serif;max-width:560px;margin:4rem auto;padding:1rem;color:#222}
    input,button{font:inherit;padding:.7rem;margin:.3rem 0;width:100%;box-sizing:border-box}
    a{color:#087f8c}.err{color:#b00020}
    </style>
    <h1>' . e($title) . '</h1>' . $body . '</html>';
}

function report_error(Throwable $e): void
{
    error_log('[user_auth] ' . $e);
    http_response_code(500);
    page(
        'خطای داخلی',
        '<p class="err">خطای داخلی رخ داد. جزئیات در گزارش سرور ثبت شد.</p>'
    );
}
