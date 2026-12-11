<?php
declare(strict_types=1);

require_once __DIR__ . '/common.php';
require_login();

$user = null;
$projects = [];
$devicesByProject = [];
$loadProblem = false;

try {
    // استفاده از اتصال مرکزی دیتابیس
    $db = user_db();

    // اطلاعات حساب
    $q = $db->prepare(
        'SELECT phone, created_at FROM auth_users WHERE id = ?'
    );
    $q->execute([(int)$_SESSION['user_id']]);
    $user = $q->fetch();

    if (!$user) {
        $_SESSION = [];
        session_destroy();
        header('Location: index.php');
        exit;
    }

    // پروژه‌های متعلق به کاربر
    $q = $db->prepare(
        'SELECT id, name, created_at
         FROM projects
         WHERE user_id = ?
         ORDER BY id DESC'
    );
    $q->execute([(int)$_SESSION['user_id']]);
    $projects = $q->fetchAll();

    // دستگاه‌های هر پروژه
    if ($projects) {
        $q = $db->prepare(
            'SELECT mac, ip, last_seen
             FROM devices
             WHERE project_name = ?
             ORDER BY mac'
        );

        foreach ($projects as $project) {
            $q->execute([$project['name']]);
            $devicesByProject[(int)$project['id']] = $q->fetchAll();
        }
    }

} catch (Throwable $e) {
    error_log('[user_auth dashboard] ' . $e);
    $loadProblem = true;
}

function dashdate($value): string
{
    if (!$value) {
        return 'ثبت نشده';
    }

    if (is_numeric($value)) {
        return date('Y/m/d', (int)$value);
    }

    return (string)$value;
}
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
        <a class="btn secondary" href="projects.php">
            مدیریت پروژه‌ها
        </a>

        <form method="post" action="logout.php" style="margin:0">
            <input type="hidden" name="csrf" value="<?=e(csrf())?>">
            <button class="btn" type="submit">خروج</button>
        </form>
    </div>
</header>

<main class="wrap">

<?php if ($loadProblem): ?>
    <div class="notice">
        بخشی از اطلاعات فعلاً در دسترس نیست.
        می‌توانید دوباره بارگذاری کنید.
    </div>
<?php endif; ?>

<section class="card">
    <h2>اطلاعات حساب</h2>

    <div class="grid">
        <div>
            <div class="label">شماره موبایل</div>
            <div class="value"><?=e($user['phone'] ?? '—')?></div>
        </div>

        <div>
            <div class="label">تاریخ ایجاد حساب</div>
            <div class="value">
                <?=e(dashdate($user['created_at'] ?? ''))?>
            </div>
        </div>
    </div>
</section>

<section class="card">
    <h2>پروژه‌های من</h2>

    <?php if (!$projects): ?>

        <div class="empty">
            هنوز پروژه‌ای ثبت نکرده‌اید.
            برای شروع، مدیریت پروژه‌ها را باز کنید.
        </div>

        <a class="btn" href="projects.php">مدیریت پروژه‌ها</a>

    <?php else: ?>

        <?php foreach ($projects as $project): ?>

            <?php
            $devices = $devicesByProject[(int)$project['id']] ?? [];
            ?>

            <article class="project">
                <h2><?=e($project['name'])?></h2>

                <div class="muted">
                    ایجاد: <?=e(dashdate($project['created_at'] ?? ''))?>
                </div>

                <?php if ($devices): ?>

                    <div class="tablewrap">
                        <table>
                            <thead>
                                <tr>
                                    <th>MAC دستگاه</th>
                                    <th>IP</th>
                                    <th>آخرین مشاهده</th>
                                </tr>
                            </thead>

                            <tbody>
                                <?php foreach ($devices as $device): ?>
                                    <tr>
                                        <td><?=e($device['mac'] ?? '')?></td>
                                        <td><?=e($device['ip'] ?? '')?></td>
                                        <td><?=e($device['last_seen'] ?? '—')?></td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>

                <?php else: ?>

                    <div class="empty">
                        هنوز دستگاهی به این پروژه تخصیص داده نشده است.
                    </div>

                <?php endif; ?>
            </article>

        <?php endforeach; ?>

    <?php endif; ?>
</section>

</main>
</body>
</html>
