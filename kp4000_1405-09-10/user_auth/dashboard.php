<?php
declare(strict_types=1);
require_once __DIR__.'/common.php';
require_login();
$user=null; $projects=[]; $devicesByProject=[]; $loadProblem=false;
try {
    $db=auth_db();
    $db->exec("CREATE TABLE IF NOT EXISTS projects (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, name TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)");
    $db->exec("CREATE TABLE IF NOT EXISTS project_members (id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL, name TEXT NOT NULL, mobile TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE)");
    $db->exec("CREATE TABLE IF NOT EXISTS devices (mac TEXT PRIMARY KEY, project_name TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '', last_seen TEXT NOT NULL DEFAULT '')");
    $q=$db->prepare('SELECT phone, created_at FROM auth_users WHERE id=?'); $q->execute([(int)$_SESSION['user_id']]); $user=$q->fetch();
    if (!$user) { $_SESSION=[]; session_destroy(); header('Location: index.php'); exit; }
    try { $q=$db->prepare('SELECT id,name,created_at FROM projects WHERE user_id=? ORDER BY id DESC'); $q->execute([(int)$_SESSION['user_id']]); $projects=$q->fetchAll(); } catch(Throwable $e) { $loadProblem=true; }
    if ($projects) {
      try { $cols=[]; foreach($db->query('PRAGMA table_info(devices)') as $c) $cols[strtolower($c['name'])]=$c['name'];
        if(isset($cols['project_name'])) { $q=$db->prepare('SELECT mac,ip,last_seen FROM devices WHERE project_name=? ORDER BY mac'); foreach($projects as $p){$q->execute([$p['name']]);$devicesByProject[(int)$p['id']]=$q->fetchAll();} }
      } catch(Throwable $e) { $devicesByProject=[]; }
    }
} catch(Throwable $e) { error_log('[user_auth dashboard] '.$e); $loadProblem=true; }
function dashdate($v): string { if(!$v)return 'ثبت نشده'; if(is_numeric($v))return date('Y/m/d',(int)$v); return (string)$v; }
?>

<!doctype html>
<html lang="fa" dir="rtl">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>داشبورد حساب کاربری</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
  <header>
    <div>
      <h1>داشبورد حساب کاربری</h1>
      <div class="sub">نمای کلی حساب و پروژه‌های شما</div>
    </div>
    <div class="actions">
      <a class="btn secondary" href="projects.php">مدیریت پروژه‌ها</a>
      <form method="post" action="logout.php" style="margin:0">
          <input type="hidden" name="csrf" value="<?=e(csrf())?>">
          <button class="btn" type="submit">خروج</button>
      </form>
    </div>
  </header>
  
  <main class="wrap">
<?php if($loadProblem): ?><div class="notice">بخشی از اطلاعات فعلاً در دسترس نیست. می‌توانید دوباره بارگذاری کنید یا به مدیریت پروژه‌ها بروید.</div><?php endif; ?>
<section class="card"><h2>اطلاعات حساب</h2><div class="grid"><div><div class="label">شماره موبایل</div><div class="value"><?=e($user['phone']??'—')?></div></div><div><div class="label">تاریخ ایجاد حساب</div><div class="value"><?=e(dashdate($user['created_at']??''))?></div></div></div></section>
<section class="card"><h2>پروژه‌های من</h2><?php if(!$projects): ?><div class="empty">هنوز پروژه‌ای ثبت نکرده‌اید. برای شروع، مدیریت پروژه‌ها را باز کنید.</div><a class="btn" href="projects.php">مدیریت پروژه‌ها</a><?php else: ?><?php foreach($projects as $p): $ds=$devicesByProject[(int)$p['id']]??[]; ?><article class="project"><h2><?=e($p['name'])?></h2><div class="muted">ایجاد: <?=e(dashdate($p['created_at']??''))?></div><?php if($ds): ?><div class="tablewrap"><table><thead><tr><th>MAC دستگاه</th><th>IP</th><th>آخرین مشاهده</th></tr></thead><tbody><?php foreach($ds as $d): ?><tr><td><?=e($d['mac']??'')?></td><td><?=e($d['ip']??'')?></td><td><?=e($d['last_seen']??'—')?></td></tr><?php endforeach; ?></tbody></table></div><?php else: ?><div class="empty">هنوز دستگاهی به این پروژه تخصیص داده نشده است.</div><?php endif; ?></article><?php endforeach; ?><?php endif; ?></section></main></body></html>
