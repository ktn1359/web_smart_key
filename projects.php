<?php
declare(strict_types=1);

require_once __DIR__ . '/common.php';
require_login();

$db = null;
$projects = [];
$members = [];
$errorMessage = null;

function projects_json(array $data, int $status = 200): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(
        $data,
        JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
    );
    exit;
}

function projects_date($value): string
{
    if (!$value) {
        return 'ثبت نشده';
    }

    if (is_numeric($value)) {
        return date('Y/m/d', (int)$value);
    }

    return (string)$value;
}

try {
    // اتصال فقط به دیتابیس اصلی
    $db = user_db();

    $userId = (int)$_SESSION['user_id'];

    // دریافت فقط پروژه‌های متعلق به کاربر واردشده
    $q = $db->prepare(
        'SELECT id, name, created_at
         FROM projects
         WHERE user_id = ?
         ORDER BY id DESC'
    );
    $q->execute([$userId]);
    $projects = $q->fetchAll();

    $projectIds = array_map(
        static fn($p) => (int)$p['id'],
        $projects
    );

    // دریافت اعضای همین پروژه‌ها
    if ($projectIds) {
        $placeholders = implode(
            ',',
            array_fill(0, count($projectIds), '?')
        );

        $q = $db->prepare(
            "SELECT id, project_id, name, mobile, created_at
             FROM project_members
             WHERE project_id IN ($placeholders)
             ORDER BY id"
        );

        $q->execute($projectIds);

        foreach ($q->fetchAll() as $member) {
            $members[(int)$member['project_id']][] = $member;
        }
    }

    // درخواست‌های JSON نیز فقط اطلاعات پروژه‌های مجاز را می‌بینند
    if (
        isset($_GET['format']) &&
        $_GET['format'] === 'json'
    ) {
        projects_json([
            'ok' => true,
            'projects' => $projects,
            'project_members' => $members
        ]);
    }

    // عملیات تغییردهنده
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        csrf_check();

        $action = (string)($_POST['action'] ?? '');
        $projectId = (int)($_POST['project_id'] ?? 0);

        if ($action === 'add_project') {
            $name = trim((string)($_POST['name'] ?? ''));

            if ($name === '' || strlen($name) > 150) {
                throw new RuntimeException(
                    'نام پروژه الزامی است و حداکثر ۱۵۰ بایت باشد.'
                );
            }

            $q = $db->prepare(
                'INSERT INTO projects (user_id, name)
                 VALUES (?, ?)'
            );

            $q->execute([$userId, $name]);

        } elseif (
            $action === 'add_member' ||
            $action === 'delete_member'
        ) {
            // بررسی مالکیت پروژه در همان درخواست
            $q = $db->prepare(
                'SELECT id
                 FROM projects
                 WHERE id = ? AND user_id = ?'
            );

            $q->execute([$projectId, $userId]);

            if (!$q->fetchColumn()) {
                throw new RuntimeException(
                    'پروژه پیدا نشد یا اجازه دسترسی ندارید.'
                );
            }

            if ($action === 'add_member') {
                $name = trim((string)($_POST['name'] ?? ''));
                $mobile = trim((string)($_POST['mobile'] ?? ''));

                if (
                    $name === '' ||
                    strlen($name) > 160 ||
                    strlen($mobile) > 40
                ) {
                    throw new RuntimeException(
                        'نام عضو الزامی است یا اطلاعات واردشده طولانی است.'
                    );
                }

                $q = $db->prepare(
                    'INSERT INTO project_members
                     (project_id, name, mobile)
                     VALUES (?, ?, ?)'
                );

                $q->execute([$projectId, $name, $mobile]);

            } else {
                $memberId = (int)($_POST['member_id'] ?? 0);

                $q = $db->prepare(
                    'DELETE FROM project_members
                     WHERE id = ? AND project_id = ?'
                );

                $q->execute([$memberId, $projectId]);
            }

        } else {
            throw new RuntimeException('عملیات نامعتبر است.');
        }

        header('Location: projects.php?saved=1');
        exit;
    }

} catch (Throwable $e) {
    error_log('[user_auth projects] ' . $e);

    if (
        isset($_GET['format']) &&
        $_GET['format'] === 'json'
    ) {
        projects_json([
            'ok' => false,
            'error' => 'خطای داخلی در دریافت اطلاعات.'
        ], 500);
    }

    http_response_code(500);
    $errorMessage = 'خطایی در دریافت یا ذخیره اطلاعات رخ داد.';
}
?>

<!doctype html>
<html lang="fa" dir="rtl">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>مدیریت پروژه‌ها</title>
    <link rel="stylesheet" href="style.css">
</head>

<body>

<header>
    <div>
        <h1>مدیریت پروژه‌ها</h1>
        <div class="sub">پروژه‌ها و اعضای شما</div>
    </div>

    <nav>
        <a class="btn secondary" href="dashboard.php">
            بازگشت به داشبورد
        </a>
    </nav>
</header>

<main class="wrap">

<?php if ($errorMessage !== null): ?>

    <div class="notice error">
        <?=e($errorMessage)?>
    </div>

<?php else: ?>

    <?php if (isset($_GET['saved'])): ?>
        <div class="notice">
            تغییرات با موفقیت ذخیره شد.
        </div>
    <?php endif; ?>

    <section class="section">
        <h2>افزودن پروژه</h2>

        <form method="post" class="topform">
            <input type="hidden" name="csrf" value="<?=e(csrf())?>">
            <input type="hidden" name="action" value="add_project">

            <input
                name="name"
                maxlength="150"
                placeholder="نام پروژه"
                required
            >

            <button type="submit">افزودن پروژه</button>
        </form>
    </section>

    <section class="section" id="projects">
        <h2>پروژه‌های من</h2>

        <?php if (!$projects): ?>

            <div class="empty">
                هنوز پروژه‌ای ثبت نکرده‌اید.
            </div>

        <?php endif; ?>

        <?php foreach ($projects as $project): ?>

            <?php
            $projectId = (int)$project['id'];
            $projectMembers = $members[$projectId] ?? [];
            ?>

            <article class="project">

                <div class="project-head">
                    <h3><?=e($project['name'])?></h3>

                    <span class="small">
                        شناسه پروژه: <?=e($projectId)?>
                    </span>
                </div>

                <div class="muted">
                    تاریخ ایجاد:
                    <?=e(projects_date($project['created_at'] ?? ''))?>
                </div>

                <div class="project-body">

                    <h3>اعضای پروژه</h3>

                    <form method="post" class="formrow">
                        <input
                            type="hidden"
                            name="csrf"
                            value="<?=e(csrf())?>"
                        >

                        <input
                            type="hidden"
                            name="action"
                            value="add_member"
                        >

                        <input
                            type="hidden"
                            name="project_id"
                            value="<?=$projectId?>"
                        >

                        <input
                            name="name"
                            placeholder="نام عضو"
                            required
                        >

                        <input
                            name="mobile"
                            placeholder="شماره موبایل"
                        >

                        <button type="submit">افزودن عضو</button>
                    </form>

                    <?php if (!$projectMembers): ?>

                        <div class="empty">
                            عضوی برای این پروژه ثبت نشده است.
                        </div>

                    <?php else: ?>

                        <div class="tablewrap">
                            <table>
                                <thead>
                                    <tr>
                                        <th>نام</th>
                                        <th>شماره موبایل</th>
                                        <th>عملیات</th>
                                    </tr>
                                </thead>

                                <tbody>
                                    <?php foreach ($projectMembers as $member): ?>

                                        <tr>
                                            <td><?=e($member['name'])?></td>
                                            <td><?=e($member['mobile'])?></td>

                                            <td>
                                                <form method="post">
                                                    <input
                                                        type="hidden"
                                                        name="csrf"
                                                        value="<?=e(csrf())?>"
                                                    >

                                                    <input
                                                        type="hidden"
                                                        name="action"
                                                        value="delete_member"
                                                    >

                                                    <input
                                                        type="hidden"
                                                        name="project_id"
                                                        value="<?=$projectId?>"
                                                    >

                                                    <input
                                                        type="hidden"
                                                        name="member_id"
                                                        value="<?=e($member['id'])?>"
                                                    >

                                                    <button
                                                        class="danger"
                                                        type="submit"
                                                    >
                                                        حذف
                                                    </button>
                                                </form>
                                            </td>
                                        </tr>

                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>

                    <?php endif; ?>

                </div>
            </article>

        <?php endforeach; ?>

    </section>

<?php endif; ?>

</main>
</body>
</html>
