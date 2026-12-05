<?php
require_once __DIR__.'/common.php';
if ($_SERVER['REQUEST_METHOD']==='POST') { 
    csrf_check(); 
    try { 
        $q = user_db()->prepare('SELECT id, password_hash FROM auth_users WHERE phone=?'); 
        $q->execute([trim((string)($_POST['phone']??''))]); 
        $u = $q->fetch(); 
        if ($u && password_verify((string)($_POST['password']??''), $u['password_hash'])) { 
            session_regenerate_id(true); 
            $_SESSION['user_id'] = (int)$u['id']; 
            header('Location: dashboard.php'); 
            exit; 
        } 
        $err = 'شماره موبایل یا گذرواژه نادرست است.'; 
    } catch(Throwable $e) { 
        report_error($e); 
        exit; 
    } 
}
$body = (!empty($err)?'<p class="err">'.e($err).'</p>':'').'
<form method="post" class="auth-form">
    <input type="hidden" name="csrf" value="'.e(csrf()).'">
    <div class="formrow">
        <label class="label">شماره موبایل:</label>
        <input name="phone" value="'.e($_POST['phone']??'').'" required autocomplete="tel" placeholder="09xxxxxxxxر">
    </div>
    <div class="formrow">
        <label class="label">گذرواژه:</label>
        <input name="password" type="password" required placeholder="رمز عبور">
    </div>
    <div class="actions">
        <button type="submit" class="btn">ورود</button>
    </div>
</form>
<p class="auth-footer">
    <a href="register.php" class="btn secondary small">ثبت‌نام</a> · <a href="forgot.php" class="btn secondary small">فراموشی گذرواژه</a>
</p>';
?>
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>ورود به سامانه خانه هوشمند</title>
    <link rel="stylesheet" href="style.css">
</head>
<body class="auth-page">
    <div class="wrap auth-wrap">
        <div class="card auth-card">
            <header>
                <h1>ورود به سامانه</h1>
                <p class="sub">مدیریت و کنترل هوشمند دستگاه‌ها</p>
            </header>
            <?= $body ?>
        </div>
    </div>
</body>
</html>
