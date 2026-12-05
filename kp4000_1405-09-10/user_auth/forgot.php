<?php
require_once __DIR__ . '/common.php';
if (file_exists(__DIR__ . '/sms.php')) {
    require_once __DIR__ . '/sms.php';
}

$err = '';
$msg = '';
$step = 1;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    $action = $_POST['action'] ?? '';

    if ($action === 'send_code') {
        $phone = trim((string)($_POST['phone'] ?? ''));
        if ($phone === '') {
            $err = 'شماره موبایل را وارد کنید.';
        } else {
            $db = user_db();
            $stmt = $db->prepare('SELECT id FROM auth_users WHERE phone = ? LIMIT 1');
            $stmt->execute([$phone]);
            $u = $stmt->fetch();

            if (!$u) {
                $err = 'کاربری با این شماره موبایل یافت نشد.';
            } else {
                $code = (string)random_int(100000, 999999);
                $_SESSION['reset_uid'] = (int)$u['id'];
                $_SESSION['reset_code'] = $code;
                $_SESSION['reset_time'] = time();

                if (function_exists('send_sms')) {
                    $sent = send_sms($phone, $code);
                    if ($sent) {
                        $step = 2;
                        $msg = 'کد تأیید ۶ رقمی به شماره شما پیامک شد.';
                    } else {
                        $err = 'خطا در ارسال پیامک. لطفاً بعداً تلاش کنید یا با مدیر تماس بگیرید.';
                    }
                } else {
                    $err = 'ماژول پیامک در دسترس نیست.';
                }
            }
        }
    } elseif ($action === 'verify_and_reset') {
        $step = 2;
        $input_code = trim((string)($_POST['code'] ?? ''));
        $new_pass = (string)($_POST['new_password'] ?? '');

        if ($input_code === '' || $new_pass === '') {
            $err = 'کد تأیید و گذرواژه جدید الزامی هستند.';
        } elseif (strlen($new_pass) < 10) {
            $err = 'گذرواژه جدید باید حداقل ۱۰ نویسه باشد.';
        } elseif (
            empty($_SESSION['reset_code']) ||
            empty($_SESSION['reset_uid']) ||
            (time() - ($_SESSION['reset_time'] ?? 0) > 300)
        ) {
            $err = 'کد منقضی شده است. لطفاً مجدداً شماره را وارد کنید.';
            $step = 1;
        } elseif ($input_code !== $_SESSION['reset_code']) {
            $err = 'کد تأیید وارد شده صحیح نمی‌باشد.';
        } else {
            $db = user_db();
            $hash = password_hash($new_pass, PASSWORD_DEFAULT);
            $stmt = $db->prepare('UPDATE auth_users SET password_hash = ? WHERE id = ?');
            $stmt->execute([$hash, (int)$_SESSION['reset_uid']]);

            unset($_SESSION['reset_uid'], $_SESSION['reset_code'], $_SESSION['reset_time']);
            $msg = 'گذرواژه شما با موفقیت تغییر کرد. اکنون می‌توانید وارد شوید.';
            $step = 3;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>بازیابی گذرواژه</title>
    <link rel="stylesheet" href="style.css">
</head>
<body class="auth-page">
    <div class="wrap auth-wrap">
        <div class="card auth-card">
            <header>
                <h1>بازیابی گذرواژه</h1>
                <p class="sub">دریافت کد تأیید پیامکی</p>
            </header>

            <?php if ($err !== ''): ?>
                <div class="notice error"><?= e($err) ?></div>
            <?php endif; ?>

            <?php if ($msg !== ''): ?>
                <div class="notice success" style="color: #23845b;"><?= e($msg) ?></div>
            <?php endif; ?>

            <?php if ($step === 1): ?>
                <form method="post" action="forgot.php" class="auth-form">
                    <input type="hidden" name="csrf" value="<?= e(csrf()) ?>">
                    <input type="hidden" name="action" value="send_code">
                    <div class="formrow">
                        <label class="label">شماره موبایل:</label>
                        <input name="phone" type="text" value="<?= e($_POST['phone'] ?? '') ?>" required placeholder="09xxxxxxxxx" autofocus>
                    </div>
                    <div class="actions">
                        <button type="submit" class="btn">ارسال کد تأیید</button>
                    </div>
                </form>
            <?php elseif ($step === 2): ?>
                <form method="post" action="forgot.php" class="auth-form">
                    <input type="hidden" name="csrf" value="<?= e(csrf()) ?>">
                    <input type="hidden" name="action" value="verify_and_reset">
                    <div class="formrow">
                        <label class="label">کد ۶ رقمی دریافتی:</label>
                        <input name="code" type="text" required placeholder="123456" autofocus>
                    </div>
                    <div class="formrow">
                        <label class="label">گذرواژه جدید (حداقل ۱۰ نویسه):</label>
                        <input name="new_password" type="password" minlength="10" required placeholder="گذرواژه جدید">
                    </div>
                    <div class="actions">
                        <button type="submit" class="btn">ثبت و تغییر گذرواژه</button>
                    </div>
                </form>
            <?php endif; ?>

            <div class="auth-footer" style="margin-top: 1.5rem; text-align: center;">
                <a class="btn secondary small" href="index.php">بازگشت به صفحه ورود</a>
            </div>
        </div>
    </div>
</body>
</html>
