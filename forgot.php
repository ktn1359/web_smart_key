<?php
declare(strict_types=1);

require_once __DIR__ . '/common.php';

if (is_file(__DIR__ . '/sms.php')) {
    require_once __DIR__ . '/sms.php';
}

$err = '';
$msg = '';
$step = 1;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();

    $action = (string)($_POST['action'] ?? '');

    try {
        if ($action === 'send_code') {
            $phone = trim((string)($_POST['phone'] ?? ''));

            if (!preg_match('/^[+0-9][0-9+ -]{7,19}$/', $phone)) {
                $err = 'شماره موبایل معتبر وارد کنید.';
            } elseif (
                time() - (int)($_SESSION['reset_last_sent'] ?? 0) < 60
            ) {
                $err = 'برای ارسال مجدد کد، ۶۰ ثانیه صبر کنید.';
            } else {
                $db = user_db();

                $stmt = $db->prepare(
                    'SELECT id FROM auth_users WHERE phone = ? LIMIT 1'
                );
                $stmt->execute([$phone]);
                $user = $stmt->fetch(PDO::FETCH_ASSOC);

                $_SESSION['reset_last_sent'] = time();

                if (!$user) {
                    $err = 'کاربری با این شماره موبایل یافت نشد.';
                } elseif (!function_exists('send_sms')) {
                    $err = 'ماژول پیامک در دسترس نیست.';
                } else {
                    $code = (string)random_int(100000, 999999);

                    if (send_sms($phone, $code)) {
                        $_SESSION['reset_uid'] = (int)$user['id'];
                        $_SESSION['reset_code_hash'] = hash('sha256', $code);
                        $_SESSION['reset_time'] = time();
                        $_SESSION['reset_attempts'] = 0;

                        $step = 2;
                        $msg = 'کد تأیید ۶ رقمی به شماره شما پیامک شد.';
                    } else {
                        unset(
                            $_SESSION['reset_uid'],
                            $_SESSION['reset_code_hash'],
                            $_SESSION['reset_time'],
                            $_SESSION['reset_attempts']
                        );

                        $err = 'خطا در ارسال پیامک. لطفاً بعداً تلاش کنید.';
                    }
                }
            }

        } elseif ($action === 'verify_and_reset') {
            $step = 2;

            $inputCode = trim((string)($_POST['code'] ?? ''));
            $newPass = (string)($_POST['new_password'] ?? '');

            if (
                empty($_SESSION['reset_uid']) ||
                empty($_SESSION['reset_code_hash']) ||
                empty($_SESSION['reset_time'])
            ) {
                $err = 'درخواست بازیابی معتبر نیست. دوباره شروع کنید.';
                $step = 1;

            } elseif (
                time() - (int)$_SESSION['reset_time'] > 300
            ) {
                unset(
                    $_SESSION['reset_uid'],
                    $_SESSION['reset_code_hash'],
                    $_SESSION['reset_time'],
                    $_SESSION['reset_attempts']
                );

                $err = 'کد منقضی شده است. دوباره درخواست کد کنید.';
                $step = 1;

            } elseif ((int)($_SESSION['reset_attempts'] ?? 0) >= 5) {
                unset(
                    $_SESSION['reset_uid'],
                    $_SESSION['reset_code_hash'],
                    $_SESSION['reset_time'],
                    $_SESSION['reset_attempts']
                );

                $err = 'تعداد تلاش‌های مجاز تمام شده است. دوباره درخواست کد کنید.';
                $step = 1;

            } elseif (
                !preg_match('/^[0-9]{6}$/', $inputCode) ||
                !hash_equals(
                    (string)$_SESSION['reset_code_hash'],
                    hash('sha256', $inputCode)
                )
            ) {
                $_SESSION['reset_attempts'] =
                    (int)($_SESSION['reset_attempts'] ?? 0) + 1;

                $remaining = max(
                    0,
                    5 - (int)$_SESSION['reset_attempts']
                );

                $err = 'کد تأیید صحیح نیست. تعداد تلاش باقی‌مانده: ' . $remaining;

            } elseif (strlen($newPass) < 10) {
                $err = 'گذرواژه جدید باید حداقل ۱۰ نویسه باشد.';

            } else {
                $db = user_db();

                $stmt = $db->prepare(
                    'UPDATE auth_users
                     SET password_hash = ?
                     WHERE id = ?'
                );

                $stmt->execute([
                    password_hash($newPass, PASSWORD_DEFAULT),
                    (int)$_SESSION['reset_uid']
                ]);

                unset(
                    $_SESSION['reset_uid'],
                    $_SESSION['reset_code_hash'],
                    $_SESSION['reset_time'],
                    $_SESSION['reset_attempts'],
                    $_SESSION['reset_last_sent']
                );

                $msg = 'گذرواژه شما با موفقیت تغییر کرد. اکنون می‌توانید وارد شوید.';
                $step = 3;
            }
        }

    } catch (Throwable $e) {
        report_error($e);
        exit;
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
            <div class="notice success" style="color:#23845b;">
                <?= e($msg) ?>
            </div>
        <?php endif; ?>

        <?php if ($step === 1): ?>
            <form method="post" action="forgot.php" class="auth-form">
                <input type="hidden" name="csrf" value="<?= e(csrf()) ?>">
                <input type="hidden" name="action" value="send_code">

                <div class="formrow">
                    <label class="label">شماره موبایل:</label>
                    <input name="phone" type="text"
                           value="<?= e($_POST['phone'] ?? '') ?>"
                           required placeholder="09xxxxxxxxx">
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
                    <input name="code" type="text"
                           inputmode="numeric" maxlength="6"
                           pattern="[0-9]{6}" required>
                </div>

                <div class="formrow">
                    <label class="label">گذرواژه جدید (حداقل ۱۰ نویسه):</label>
                    <input name="new_password" type="password"
                           minlength="10" required>
                </div>

                <div class="actions">
                    <button type="submit" class="btn">
                        ثبت و تغییر گذرواژه
                    </button>
                </div>
            </form>
        <?php endif; ?>

        <div class="auth-footer"
             style="margin-top:1.5rem;text-align:center;">
            <a class="btn secondary small" href="index.php">
                بازگشت به صفحه ورود
            </a>
        </div>
    </div>
</div>
</body>
</html>
