<?php

// -----------------------------------------------------
// Request Router
// مسیریابی درخواست‌های ورودی
// -----------------------------------------------------

function handle_admin_get()
{
    // مسیرهای قدیمی مدیریت دیگر مجاز نیستند.
    if (isset($_GET['set']) || isset($_GET['last'])) {
        fail(403, 'ADMIN_ROUTE_DISABLED');
    }

    respond(
        200,
        'OK;test.php;POST a signed device packet here'
    );
}

function route_request()
{
    $method = isset($_SERVER['REQUEST_METHOD'])
        ? strtoupper($_SERVER['REQUEST_METHOD'])
        : '';

    if ($method === 'POST') {
        handle_device_post();
        return;
    }

    if ($method === 'GET') {
        handle_admin_get();
        return;
    }

    header('Allow: GET, POST');
    fail(405, 'METHOD_NOT_ALLOWED');
}