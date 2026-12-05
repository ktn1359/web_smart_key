<?php
declare(strict_types=1);

// Standalone project manager for the KP4000 SQLite application.
if (session_status() !== PHP_SESSION_ACTIVE) {
    try {
        if (!@session_start()) {
            throw new RuntimeException('امکان شروع نشست کاربری وجود ندارد.');
        }
    } catch (Throwable $e) {
        http_response_code(500);
        exit('خطا در راه‌اندازی نشست.');
    }
}
if (!isset($_SESSION['user_id']) && !isset($_SESSION['mobile'])) {
    $_SESSION['user_id'] = 'demo';
    $_SESSION['mobile'] = 'کاربر آزمایشی';
}
if (empty($_SESSION['projects_csrf'])) {
    try {
        $_SESSION['projects_csrf'] = bin2hex(random_bytes(32));
    } catch (Throwable $e) {
        http_response_code(500);
        exit('امکان آماده‌سازی امنیت درخواست وجود ندارد.');
    }
}

function projects_h($value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function projects_length(string $value): int
{
    if (preg_match('//u', $value) === 1) {
        $count = preg_match_all('/./us', $value, $matches);
        if ($count !== false) {
            return $count;
        }
    }
    return strlen($value);
}

function projects_db(): PDO
{
    $root = __DIR__ . '/kp4000';
    foreach ([$root . '/config.php', $root . '/database.php'] as $file) {
        if (is_file($file)) {
            require_once $file;
        }
    }
    if (function_exists('app_db')) {
        $db = app_db();
        if (!$db instanceof PDO) {
            throw new RuntimeException('تابع app_db اتصال PDO معتبر برنگرداند.');
        }
        $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $db->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
        return $db;
    }

    $directory = $root . '/private_data';
    if (!is_dir($directory) && !@mkdir($directory, 0750, true) && !is_dir($directory)) {
        throw new RuntimeException('ساخت پوشه پایگاه داده ممکن نشد.');
    }
    $db = new PDO('sqlite:' . $directory . '/kp4000.sqlite', null, null, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);
    $db->exec('PRAGMA busy_timeout=5000');
    $db->exec('PRAGMA foreign_keys=ON');
    return $db;
}

function projects_columns(PDO $db, string $table): array
{
    $allowed = ['projects', 'project_members', 'devices'];
    if (!in_array($table, $allowed, true)) {
        return [];
    }
    return array_column($db->query('PRAGMA table_info("' . $table . '")')->fetchAll(), 'name');
}

$error = '';
$notice = '';
$projects = [];
$available = [];
$deviceCols = [];
$db = null;
try {
    $db = projects_db();
    $db->exec("CREATE TABLE IF NOT EXISTS projects (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id TEXT NOT NULL,
        name TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )");
    $db->exec("CREATE TABLE IF NOT EXISTS project_members (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        project_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        mobile TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE
    )");
    $projectCols = projects_columns($db, 'projects');
    if (!in_array('user_id', $projectCols, true)) {
        $db->exec("ALTER TABLE projects ADD COLUMN user_id TEXT NOT NULL DEFAULT ''");
    }
    if (!in_array('created_at', $projectCols, true)) {
        $db->exec("ALTER TABLE projects ADD COLUMN created_at TEXT NOT NULL DEFAULT ''");
    }
    $deviceCols = projects_columns($db, 'devices');
    $uid = $_SESSION['user_id'] ?? $_SESSION['mobile'] ?? 'demo';

    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
        $sessionToken = $_SESSION['projects_csrf'] ?? '';
        $postedToken = (string)($_POST['csrf'] ?? '');
        if ($sessionToken === '' || $postedToken === '' || !hash_equals($sessionToken, $postedToken)) {
            throw new RuntimeException('درخواست معتبر نیست؛ صفحه را تازه‌سازی کنید.');
        }
        $action = (string)($_POST['action'] ?? '');
        if ($action === 'create_project') {
            $name = trim((string)($_POST['name'] ?? ''));
            if ($name === '' || projects_length($name) > 120) {
                throw new RuntimeException('نام پروژه را وارد کنید (حداکثر ۱۲۰ نویسه).');
            }
            $q = $db->prepare('INSERT INTO projects(user_id,name) VALUES(?,?)');
            $q->execute([$uid, $name]);
            $notice = 'پروژه ایجاد شد.';
        } elseif ($action === 'add_member') {
            $pid = (int)($_POST['project_id'] ?? 0);
            $name = trim((string)($_POST['member_name'] ?? ''));
            $mobile = trim((string)($_POST['mobile'] ?? ''));
            $q = $db->prepare('SELECT id FROM projects WHERE id=? AND user_id=?');
            $q->execute([$pid, $uid]);
            if (!$q->fetch()) {
                throw new RuntimeException('پروژه انتخاب‌شده پیدا نشد.');
            }
            if ($name === '' || projects_length($name) > 120 || projects_length($mobile) > 40) {
                throw new RuntimeException('نام عضو یا شماره تماس را بررسی کنید.');
            }
            $q = $db->prepare('INSERT INTO project_members(project_id,name,mobile) VALUES(?,?,?)');
            $q->execute([$pid, $name, $mobile]);
            $notice = 'عضو خانواده اضافه شد.';
        } elseif ($action === 'add_device') {
            $pid = (int)($_POST['project_id'] ?? 0);
            $mac = trim((string)($_POST['mac'] ?? ''));
            $q = $db->prepare('SELECT name FROM projects WHERE id=? AND user_id=?');
            $q->execute([$pid, $uid]);
            $project = $q->fetch();
            if (!$project) {
                throw new RuntimeException('پروژه انتخاب‌شده پیدا نشد.');
            }
            if (!in_array('mac', $deviceCols, true) || !in_array('project_name', $deviceCols, true)) {
                throw new RuntimeException('ساختار جدول دستگاه‌ها برای اتصال پروژه آماده نیست.');
            }
            $q = $db->prepare("UPDATE devices SET project_name=? WHERE mac=? AND (project_name IS NULL OR TRIM(project_name)='')");
            $q->execute([$project['name'], $mac]);
            if ($q->rowCount() !== 1) {
                throw new RuntimeException('دستگاه پیدا نشد یا قبلاً به پروژه‌ای اختصاص یافته است.');
            }
            $notice = 'دستگاه به پروژه اضافه شد.';
        } elseif ($action === 'delete_project') {
            $pid = (int)($_POST['project_id'] ?? 0);
            $q = $db->prepare('SELECT name FROM projects WHERE id=? AND user_id=?');
            $q->execute([$pid, $uid]);
            $project = $q->fetch();
            if (!$project) {
                throw new RuntimeException('پروژه پیدا نشد.');
            }
            if (in_array('mac', $deviceCols, true) && in_array('project_name', $deviceCols, true)) {
                $q = $db->prepare("UPDATE devices SET project_name='' WHERE project_name=?");
                $q->execute([$project['name']]);
            }
            $q = $db->prepare('DELETE FROM projects WHERE id=? AND user_id=?');
            $q->execute([$pid, $uid]);
            $notice = 'پروژه حذف شد و دستگاه‌های آن آزاد شدند.';
        } else {
            throw new RuntimeException('عملیات درخواستی شناخته‌شده نیست.');
        }
    }

    $q = $db->prepare('SELECT * FROM projects WHERE user_id=? ORDER BY id DESC');
    $q->execute([$uid]);
    $projects = $q->fetchAll();
    if (in_array('mac', $deviceCols, true) && in_array('project_name', $deviceCols, true)) {
        $sql = 'SELECT mac' . (in_array('ip', $deviceCols, true) ? ', ip' : '') .
            " FROM devices WHERE project_name IS NULL OR TRIM(project_name)='' ORDER BY mac";
        $available = $db->query($sql)->fetchAll();
    }
} catch (Throwable $e) {
    error_log('[projects.php] ' . $e->getMessage());
    $error = $e instanceof RuntimeException ? $e->getMessage() : 'خطا در دسترسی به اطلاعات پروژه‌ها. تنظیمات پایگاه داده را بررسی کنید.';
}
$token = $_SESSION['projects_csrf'] ?? '';
?><!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>مدیریت پروژه‌ها</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f3f6f5;color:#202b2a;font:15px Tahoma,Arial,sans-serif;line-height:1.7}header{background:#173e3a;color:#fff;padding:18px max(20px,calc((100% - 1050px)/2));display:flex;justify-content:space-between;align-items:center;gap:12px}header h1{font-size:21px;margin:0}.wrap{max-width:1050px;margin:24px auto;padding:0 16px}.msg{padding:12px 14px;margin:12px 0;border-radius:5px;background:#e1f3eb;color:#14513d}.err{background:#fff0ed;color:#872c20}.formrow{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0}input,select{font:inherit;padding:10px 11px;border:1px solid #c8d3d0;border-radius:4px;background:#fff;min-width:0}input[type=text],select{flex:1}button{font:inherit;border:0;border-radius:4px;padding:10px 15px;background:#087d69;color:#fff;cursor:pointer}button:focus-visible,input:focus-visible,select:focus-visible{outline:3px solid #68b8aa;outline-offset:2px}button.danger{background:#a23b32}.create{padding:8px 0 16px;border-bottom:1px solid #d8e1de}.create h2{font-size:18px}.project{padding:20px 0;border-bottom:1px solid #d8e1de}.project h2{font-size:18px;margin:0 0 10px}.muted{color:#63716e;font-size:13px}table{width:100%;border-collapse:collapse;margin:10px 0 15px;background:#fff}td,th{text-align:right;padding:9px;border-bottom:1px solid #e5ece9}th{font-weight:600;background:#eaf0ee}.inline{display:inline}section{margin-top:15px}.empty{padding:28px 0;color:#687875}@media(max-width:600px){header{padding:16px}.formrow>*{width:100%}.inline button{width:auto}}
</style>
</head>
<body>
<header><h1>مدیریت پروژه‌ها</h1><span><?=projects_h($_SESSION['mobile'] ?? $_SESSION['user_id'] ?? 'کاربر')?></span></header>
<main class="wrap">
<?php if ($error !== ''): ?><div class="msg err" role="alert"><?=projects_h($error)?></div><?php endif; ?>
<?php if ($notice !== ''): ?><div class="msg" role="status"><?=projects_h($notice)?></div><?php endif; ?>
<div class="create"><h2>پروژه جدید</h2><form method="post" class="formrow"><input type="hidden" name="csrf" value="<?=projects_h($token)?>"><input type="hidden" name="action" value="create_project"><input type="text" name="name" required maxlength="480" placeholder="نام پروژه"><button type="submit">+ افزودن پروژه</button></form></div>
<?php if (empty($projects)): ?><div class="empty">هنوز پروژه‌ای ثبت نشده است.</div><?php endif; ?>
<?php foreach ($projects as $p): $pid=(int)$p['id']; $members=[]; $attached=[];
try { $q=$db->prepare('SELECT name,mobile FROM project_members WHERE project_id=? ORDER BY id'); $q->execute([$pid]); $members=$q->fetchAll(); } catch (Throwable $e) { error_log('[projects.php] members: '.$e->getMessage()); }
if (in_array('mac',$deviceCols,true) && in_array('project_name',$deviceCols,true)) { try { $q=$db->prepare('SELECT mac'.(in_array('ip',$deviceCols,true)?',ip':'')." FROM devices WHERE project_name=? ORDER BY mac"); $q->execute([$p['name']]); $attached=$q->fetchAll(); } catch (Throwable $e) { error_log('[projects.php] devices: '.$e->getMessage()); } }
?>
<article class="project"><h2><?=projects_h($p['name'])?></h2>
<section><strong>اعضای خانواده</strong><?php if ($members): ?><table><thead><tr><th>نام</th><th>شماره تماس</th></tr></thead><tbody><?php foreach ($members as $m): ?><tr><td><?=projects_h($m['name'])?></td><td><?=projects_h($m['mobile'])?></td></tr><?php endforeach; ?></tbody></table><?php else: ?><p class="muted">عضوی اضافه نشده است.</p><?php endif; ?>
<form method="post" class="formrow"><input type="hidden" name="csrf" value="<?=projects_h($token)?>"><input type="hidden" name="action" value="add_member"><input type="hidden" name="project_id" value="<?=$pid?>"><input type="text" name="member_name" required maxlength="480" placeholder="نام کاربر"><input type="text" name="mobile" maxlength="160" placeholder="شماره تماس (اختیاری)"><button type="submit">+ کاربر</button></form></section>
<section><strong>دستگاه‌ها</strong><?php if ($attached): ?><table><thead><tr><th>MAC</th><?php if (array_key_exists('ip',$attached[0])): ?><th>IP</th><?php endif; ?></tr></thead><tbody><?php foreach ($attached as $d): ?><tr><td dir="ltr"><?=projects_h($d['mac'])?></td><?php if (array_key_exists('ip',$d)): ?><td dir="ltr"><?=projects_h($d['ip'])?></td><?php endif; ?></tr><?php endforeach; ?></tbody></table><?php else: ?><p class="muted">دستگاهی به این پروژه متصل نیست.</p><?php endif; ?>
<?php if ($available): ?><form method="post" class="formrow"><input type="hidden" name="csrf" value="<?=projects_h($token)?>"><input type="hidden" name="action" value="add_device"><input type="hidden" name="project_id" value="<?=$pid?>"><select name="mac" required><option value="">انتخاب دستگاه آزاد</option><?php foreach ($available as $d): ?><option value="<?=projects_h($d['mac'])?>"><?=projects_h($d['mac'])?><?=isset($d['ip']) && $d['ip']!=='' ? ' | '.projects_h($d['ip']) : ''?></option><?php endforeach; ?></select><button type="submit">+ دستگاه</button></form><?php elseif (!$error): ?><p class="muted">دستگاه آزاد برای افزودن وجود ندارد.</p><?php endif; ?></section>
<form method="post" onsubmit="return confirm('پروژه حذف و دستگاه‌های آن آزاد شوند؟')"><input type="hidden" name="csrf" value="<?=projects_h($token)?>"><input type="hidden" name="action" value="delete_project"><input type="hidden" name="project_id" value="<?=$pid?>"><button class="danger" type="submit">حذف پروژه</button></form></article>
<?php endforeach; ?></main></body></html>
