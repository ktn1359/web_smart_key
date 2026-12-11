<?php
declare(strict_types=1);

require_once __DIR__ . '/common.php';

$err = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();

    $phone = trim((string)($_POST['phone'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    if (
        !preg_match('/^[+0-9][0-9+ -]{7,19}$/', $phone) ||
        strlen($password) < 10
    ) {
        $err = 'شماره معتبر و گذرواژه حداقل ۱۰ نویسه‌ای وارد کنید.';
    } else {
        try {
            $db = user_db();

            $stmt = $db->prepare(
                'INSERT INTO auth_users
                (phone, password_hash, created_at)
                VALUES (?, ?, ?)'
            );

            $stmt->execute([
                $phone,
                password_hash($password, PASSWORD_DEFAULT),
                time()
            ]);

            $userId = (int)$db->lastInsertId();

            session_regenerate_id(true);
            $_SESSION['user_id'] = $userId;

            header('Location: dashboard.php');
            exit;

        } catch (PDOException $e) {
            if (str_contains($e->getMessage(), 'UNIQUE')) {
                $err = 'این شماره قبلاً ثبت شده است.';
            } else {
                report_error($e);
                exit;
            }
        } catch (Throwable $e) {
            report_error($e);
            exit;
        }
    }
}

$body = ($err
    ? '<p class="err">' . e($err) . '</p>'
    : ''
);

$body .= '
<form method="post">
    <input type="hidden" name="csrf" value="' . e(csrf()) . '">
    <input name="phone" required placeholder="شماره موبایل">
    <input name="password" type="password"
           minlength="10" required
           placeholder="گذرواژه (حداقل ۱۰ نویسه)">
    <button type="submit">ایجاد حساب</button>
</form>
<a href="index.php">بازگشت به ورود</a>';

page('ثبت‌نام', $body);
