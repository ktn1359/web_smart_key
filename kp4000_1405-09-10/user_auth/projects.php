<?php
declare(strict_types=1);

if (session_status() !== PHP_SESSION_ACTIVE) {
    ini_set('session.use_strict_mode', '1');
    session_set_cookie_params(['httponly'=>true, 'secure'=>!empty($_SERVER['HTTPS']), 'samesite'=>'Lax']);
    session_start();
}

function h($v): string { return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
function json_out(array $data, int $status=200): void { http_response_code($status); header('Content-Type: application/json; charset=utf-8'); echo json_encode($data, JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES); exit; }
function plain_len(string $s): int { return strlen($s); }
function tables(PDO $db, string $schema='main'): array {
    $schema = preg_replace('/[^A-Za-z0-9_]/', '', $schema);
    $out=[]; foreach ($db->query("PRAGMA {$schema}.table_info(devices)") as $r) $out[strtolower((string)$r['name'])]=$r['name']; return $out;
}
function has_table(PDO $db, string $table): bool { $q=$db->prepare("SELECT 1 FROM main.sqlite_master WHERE type='table' AND name=?"); $q->execute([$table]); return (bool)$q->fetchColumn(); }

$base = dirname(__DIR__);
$candidates = [$base.'/devices_database.sqlite', $base.'/kp4000/private_data/kp4000.sqlite', $base.'/devices.sqlite', __DIR__.'/user_auth.sqlite'];
$db=null; $selected=''; $deviceSchema='main'; $deviceTable='devices';
try {
    if (!extension_loaded('pdo_sqlite')) throw new RuntimeException('افزونه PDO SQLite فعال نیست.');
    foreach ($candidates as $path) {
        if (!is_file($path) || !is_readable($path)) continue;
        try { $test=new PDO('sqlite:'.$path, null, null, [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]); $q=$test->query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='devices'"); if ($q && $q->fetchColumn()) { $db=$test; $selected=$path; break; } } catch (Throwable $e) {}
    }
    if (!$db) {
        $path=$candidates[0]; $dir=dirname($path); if (!is_dir($dir) || !is_writable($dir)) throw new RuntimeException('پایگاه‌داده‌ای شامل جدول دستگاه‌ها پیدا نشد و امکان ساخت پایگاه‌داده اصلی وجود ندارد.');
        $db=new PDO('sqlite:'.$path, null, null, [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]); $selected=$path;
    }
    $db->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
    $db->exec('PRAGMA foreign_keys=ON');
    $db->exec("CREATE TABLE IF NOT EXISTS projects (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, name TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)");
    $db->exec("CREATE TABLE IF NOT EXISTS project_members (id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL, name TEXT NOT NULL, mobile TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE)");
    $projectCols=[]; foreach($db->query('PRAGMA table_info(projects)') as $r) $projectCols[strtolower($r['name'])]=$r['name'];
    $memberCols=[]; foreach($db->query('PRAGMA table_info(project_members)') as $r) $memberCols[strtolower($r['name'])]=$r['name'];
    $nameCol=$memberCols['name']??$memberCols['member_name']??null;
    if (!$nameCol) { $db->exec("ALTER TABLE project_members ADD COLUMN name TEXT NOT NULL DEFAULT ''"); $nameCol='name'; }
    if (!isset($memberCols['mobile'])) $db->exec("ALTER TABLE project_members ADD COLUMN mobile TEXT NOT NULL DEFAULT ''");
    $deviceCols=tables($db);
    if (!$deviceCols) {
        $db->exec("CREATE TABLE devices (mac TEXT PRIMARY KEY, project_name TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '', last_seen TEXT NOT NULL DEFAULT '')");
        $deviceCols=tables($db);
    }
    $macCol=$deviceCols['mac']??$deviceCols['mac_address']??$deviceCols['serial_number']??null;
    if (!$macCol) throw new RuntimeException('در جدول devices ستون MAC یا serial_number وجود ندارد.');
    if (!isset($deviceCols['project_name'])) {
        try { $db->exec("ALTER TABLE devices ADD COLUMN project_name TEXT NOT NULL DEFAULT ''"); $deviceCols=tables($db); }
        catch (Throwable $e) { throw new RuntimeException('ستون project_name قابل افزودن نیست؛ دسترسی نوشتن پایگاه‌داده را بررسی کنید.'); }
    }
    $ipCol=$deviceCols['ip']??$deviceCols['ip_address']??null;
    $lastCol=$deviceCols['last_seen']??$deviceCols['last_seen_timestamp']??$deviceCols['last_seen_date']??$deviceCols['updated_at']??null;
    $owner=null;
    if (isset($_SESSION['user_id'])) $owner=(int)$_SESSION['user_id']; elseif (isset($_SESSION['uid'])) $owner=(int)$_SESSION['uid'];
    $isJson=isset($_GET['format']) && $_GET['format']==='json';
    if ($owner===null && !$isJson) { http_response_code(401); echo 'برای مشاهده این صفحه وارد حساب کاربری شوید.'; exit; }
    if (empty($_SESSION['projects_csrf'])) $_SESSION['projects_csrf']=bin2hex(random_bytes(32));
    $projectIdCol=$projectCols['id']??'id'; $projectNameCol=$projectCols['name']??'name'; $ownerCol=$projectCols['user_id']??null;
    $allowedProject=function(int $id) use($db,$ownerCol,$owner,$projectIdCol): bool {
        $sql='SELECT 1 FROM projects WHERE '.$projectIdCol.'=?'.($owner!==null && $ownerCol ? ' AND '.$ownerCol.'=?' : ''); $q=$db->prepare($sql); $q->execute($owner!==null && $ownerCol ? [$id,$owner] : [$id]); return (bool)$q->fetchColumn();
    };
    if ($_SERVER['REQUEST_METHOD']==='POST') {
        if (!hash_equals((string)$_SESSION['projects_csrf'], (string)($_POST['csrf']??''))) { if($isJson) json_out(['ok'=>false,'error'=>'CSRF validation failed'],400); http_response_code(400); exit('درخواست نامعتبر است.'); }
        $action=(string)($_POST['action']??''); $pid=(int)($_POST['project_id']??0);
        if (in_array($action,['add_member','delete_member','assign_device','unassign_device'],true) && !$allowedProject($pid)) throw new RuntimeException('پروژه پیدا نشد یا دسترسی ندارید.');
        if ($action==='add_project') {
            $name=trim((string)($_POST['name']??'')); if($name==='' || plain_len($name)>150) throw new RuntimeException('نام پروژه الزامی و باید حداکثر ۱۵۰ بایت باشد.');
            $cols=[$projectNameCol]; $vals=[$name]; if($ownerCol){$cols[]=$ownerCol;$vals[]=$owner;} $q=$db->prepare('INSERT INTO projects ('.implode(',', $cols).') VALUES ('.implode(',',array_fill(0,count($cols),'?')).')'); $q->execute($vals);
        } elseif ($action==='add_member') {
            $name=trim((string)($_POST['name']??'')); $mobile=trim((string)($_POST['mobile']??'')); if($name==='' || plain_len($name)>160 || plain_len($mobile)>40) throw new RuntimeException('نام عضو الزامی است و اطلاعات واردشده طولانی است.');
            $q=$db->prepare('INSERT INTO project_members (project_id,'.$nameCol.',mobile) VALUES (?,?,?)'); $q->execute([$pid,$name,$mobile]);
        } elseif ($action==='delete_member') { $db->prepare('DELETE FROM project_members WHERE id=? AND project_id=?')->execute([(int)($_POST['member_id']??0),$pid]);
        } elseif ($action==='assign_device') {
            $mac=trim((string)($_POST['mac']??'')); if($mac==='') throw new RuntimeException('MAC دستگاه را وارد یا انتخاب کنید.');
            $q=$db->prepare('SELECT '.$macCol.' AS mac, project_name FROM devices WHERE '.$macCol.'=? COLLATE NOCASE'); $q->execute([$mac]); $row=$q->fetch(); if(!$row) throw new RuntimeException('دستگاه با این MAC پیدا نشد.');
            if(trim((string)$row['project_name'])!=='' && strcasecmp(trim((string)$row['project_name']), (string)$db->query('SELECT '.$projectNameCol.' FROM projects WHERE '.$projectIdCol.'='.(int)$pid)->fetchColumn())!==0) throw new RuntimeException('این دستگاه قبلاً به پروژه دیگری تخصیص یافته است.');
            $projectName=(string)$db->query('SELECT '.$projectNameCol.' FROM projects WHERE '.$projectIdCol.'='.(int)$pid)->fetchColumn(); $q=$db->prepare('UPDATE devices SET project_name=? WHERE '.$macCol.'=?'); $q->execute([$projectName,$mac]);
        } elseif ($action==='unassign_device') { $mac=trim((string)($_POST['mac']??'')); $q=$db->prepare('UPDATE devices SET project_name=\'\' WHERE '.$macCol.'=? AND project_name=(SELECT '.$projectNameCol.' FROM projects WHERE '.$projectIdCol.'=?)'); $q->execute([$mac,$pid]);
        } else throw new RuntimeException('عملیات نامعتبر است.');
        if ($isJson) json_out(['ok'=>true,'action'=>$action]); header('Location: '.$_SERVER['PHP_SELF'].'?saved=1#projects'); exit;
    }
    $filter=($owner!==null && $ownerCol) ? ' WHERE '.$ownerCol.'='.((int)$owner) : '';
    $projects=$db->query('SELECT '.$projectIdCol.' AS id, '.$projectNameCol.' AS name, created_at FROM projects'.$filter.' ORDER BY '.$projectIdCol.' DESC')->fetchAll();
    $allDevices=[]; $sql='SELECT '.$macCol.' AS mac, '.($ipCol?$ipCol:'\'\'').' AS ip, '.($lastCol?$lastCol:'\'\'').' AS last_seen, project_name FROM devices ORDER BY '.$macCol; $allDevices=$db->query($sql)->fetchAll();
    $members=[]; foreach($db->query('SELECT id,project_id,'.$nameCol.' AS name,mobile,created_at FROM project_members ORDER BY id') as $m) $members[(int)$m['project_id']][]=$m;
    if($isJson) json_out(['ok'=>true,'database'=>basename($selected),'projects'=>$projects,'project_members'=>$members,'devices'=>$allDevices,'unassigned_devices'=>array_values(array_filter($allDevices,fn($d)=>trim((string)$d['project_name'])===''))]);
} catch (Throwable $e) {
    if(isset($_GET['format']) && $_GET['format']==='json') json_out(['ok'=>false,'error'=>$e->getMessage()],500);
    http_response_code(500); $fatal=$e->getMessage();
}
?>
<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>مدیریت پروژه‌ها</title><link rel="stylesheet" href="style.css"></head><body><header><div><h1>مدیریت پروژه‌ها</h1><div class="sub">پروژه، اعضا و دستگاه‌های متصل</div></div><nav style="display:flex;gap:8px;flex-wrap:wrap"><a class="btn secondary" href="dashboard.php">بازگشت به داشبورد</a><a class="btn secondary" href="?format=json">خروجی JSON</a></nav></header><main class="wrap">
<?php if(isset($fatal)): ?><div class="notice error"><?=h($fatal)?></div><?php else: ?>
<?php if(isset($_GET['saved'])): ?><div class="notice">تغییرات با موفقیت ذخیره شد.</div><?php endif; ?>
<section class="section" id="projects"><h2>افزودن پروژه</h2><form class="topform" method="post"><input type="hidden" name="csrf" value="<?=h($_SESSION['projects_csrf'])?>"><input type="hidden" name="action" value="add_project"><input name="name" maxlength="150" placeholder="نام پروژه" required><button type="submit">+ افزودن پروژه</button></form></section>
<section class="section"><h2>پروژه‌ها</h2><?php if(!$projects): ?><div class="empty">هنوز پروژه‌ای ثبت نشده است.</div><?php endif; ?>
<?php foreach($projects as $p): $pid=(int)$p['id']; $assigned=array_values(array_filter($allDevices,fn($d)=>strcasecmp(trim((string)$d['project_name']),(string)$p['name'])===0)); ?>
<article class="project"><div class="project-head"><h3><?=h($p['name'])?></h3><span class="small">شناسه پروژه: <?=h($pid)?></span></div><div class="project-body"><div class="grid"><section><h3>اعضا</h3><form method="post" class="formrow"><input type="hidden" name="csrf" value="<?=h($_SESSION['projects_csrf'])?>"><input type="hidden" name="action" value="add_member"><input type="hidden" name="project_id" value="<?=$pid?>"><input name="name" placeholder="نام عضو" required><input name="mobile" placeholder="شماره موبایل"><button type="submit">+ کاربر</button></form><?php if(empty($members[$pid])): ?><div class="empty">عضوی ثبت نشده است.</div><?php else: ?><div class="tablewrap"><table><thead><tr><th>نام</th><th>موبایل</th><th></th></tr></thead><tbody><?php foreach($members[$pid] as $m): ?><tr><td><?=h($m['name'])?></td><td><?=h($m['mobile'])?></td><td><form method="post"><input type="hidden" name="csrf" value="<?=h($_SESSION['projects_csrf'])?>"><input type="hidden" name="action" value="delete_member"><input type="hidden" name="project_id" value="<?=$pid?>"><input type="hidden" name="member_id" value="<?=h($m['id'])?>"><button class="danger" type="submit">حذف</button></form></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section>
<section><h3>دستگاه‌ها</h3><form method="post" class="formrow"><input type="hidden" name="csrf" value="<?=h($_SESSION['projects_csrf'])?>"><input type="hidden" name="action" value="assign_device"><input type="hidden" name="project_id" value="<?=$pid?>"><input name="mac" list="unassigned-list" placeholder="انتخاب دستگاه آزاد یا ورود MAC" required><button type="submit">+ دستگاه</button></form><?php if(!$assigned): ?><div class="empty">دستگاهی به این پروژه تخصیص نیافته است.</div><?php else: ?><div class="tablewrap"><table><thead><tr><th>MAC</th><th>IP</th><th>آخرین مشاهده</th><th></th></tr></thead><tbody><?php foreach($assigned as $d): ?><tr><td><?=h($d['mac'])?></td><td><?=h($d['ip'])?></td><td><?=h($d['last_seen'])?></td><td><form method="post"><input type="hidden" name="csrf" value="<?=h($_SESSION['projects_csrf'])?>"><input type="hidden" name="action" value="unassign_device"><input type="hidden" name="project_id" value="<?=$pid?>"><input type="hidden" name="mac" value="<?=h($d['mac'])?>"><button class="danger" type="submit">لغو تخصیص</button></form></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section></div></div></article><?php endforeach; ?></section>
<datalist id="unassigned-list"><?php foreach($allDevices as $d) if(trim((string)$d['project_name'])===''): ?><option value="<?=h($d['mac'])?>"><?php endif; ?></datalist>
<section class="section"><h2>دستگاه‌های تخصیص‌نیافته</h2><?php $free=array_values(array_filter($allDevices,fn($d)=>trim((string)$d['project_name'])==='')); if(!$free): ?><div class="empty">دستگاه آزاد وجود ندارد.</div><?php else: ?><div class="tablewrap"><table><thead><tr><th>MAC</th><th>IP</th><th>آخرین مشاهده</th></tr></thead><tbody><?php foreach($free as $d): ?><tr><td><?=h($d['mac'])?></td><td><?=h($d['ip'])?></td><td><?=h($d['last_seen'])?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></section>
<section class="section"><h2>مشاهده همه دستگاه‌ها و کد پروژه</h2><div class="tablewrap"><table><thead><tr><th>MAC</th><th>IP</th><th>آخرین مشاهده</th><th>پروژه فعلی</th></tr></thead><tbody><?php if(!$allDevices): ?><tr><td colspan="4">دستگاهی ثبت نشده است.</td></tr><?php else: foreach($allDevices as $d): ?><tr><td><?=h($d['mac'])?></td><td><?=h($d['ip'])?></td><td><?=h($d['last_seen'])?></td><td><?=trim((string)$d['project_name'])!==''?'<span class="tag">'.h($d['project_name']).'</span>':'—'?></td></tr><?php endforeach; endif; ?></tbody></table></div></section>
<footer>پایگاه‌داده فعال: <?=h(basename($selected))?></footer><?php endif; ?></main></body></html>
