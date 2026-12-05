<?php
declare(strict_types=1);

/**
 * SQLite storage for authenticated and decoded device status packets.
 *
 * Input format:
 * [
 *   'mac'            => 'A1B2C3D4E5F6', // hex string, 6 bytes
 *   'ip'             => '192.168.1.10',
 *   'device_type'    => 1,
 *   'device_info_2'  => 0,
 *   'relay_count'    => 4,
 *   'touch_count'    => 4,
 *   'relays'         => [1 => 1, 2 => 0, 3 => 1, 4 => 0],
 *   'touches'        => [1 => 0, 2 => 1, 3 => 0, 4 => 0],
 *   'timer_count'    => 1,
 *   'timers'         => [1 => '...24 HEX CHARACTERS...'], // raw 12-byte record
 * ]
 */

// ===================
function sqliteStoreBaseTypes(): array
{
    $types = [
        'ip'            => 'TEXT',
        'device_type'   => 'INTEGER',
        'device_info_2' => 'INTEGER',
        'relay_count'   => 'INTEGER',
        'touch_count'   => 'INTEGER',
        'timer_count'   => 'INTEGER',
    ];

    for ($i = 1; $i <= 16; $i++) {
        $types['relay_' . $i] = 'INTEGER';
    }

    for ($i = 1; $i <= 16; $i++) {
        $types['touch_' . $i] = 'INTEGER';
    }

    return $types;
}

function sqliteQuoteIdentifier(string $name): string
{
    if (!preg_match('/^[a-zA-Z][a-zA-Z0-9_]*$/', $name)) {
        throw new InvalidArgumentException('Invalid SQLite identifier.');
    }

    return '"' . $name . '"';
}

function sqliteStoreConnection(): PDO
{
    static $pdo = null;

    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $directory = __DIR__ . '/data';

    if (!is_dir($directory) &&
        !mkdir($directory, 0775, true) &&
        !is_dir($directory)) {
        throw new RuntimeException('Cannot create SQLite data directory.');
    }

    $dbPath = $directory . '/devices.sqlite';

    $pdo = new PDO('sqlite:' . $dbPath, null, null, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_TIMEOUT            => 5,
    ]);

    $pdo->exec('PRAGMA foreign_keys = ON');
    $pdo->exec('PRAGMA busy_timeout = 5000');
    $pdo->exec('PRAGMA journal_mode = WAL');

    $types = sqliteStoreBaseTypes();

    $deviceColumns = [
        '"mac" TEXT PRIMARY KEY COLLATE NOCASE
            CHECK(length(mac) = 12 AND mac NOT GLOB \'*[^0-9A-F]*\')',
        '"first_seen" TEXT NOT NULL',
        '"last_seen" TEXT NOT NULL',
    ];

    foreach ($types as $column => $type) {
        $deviceColumns[] = sqliteQuoteIdentifier($column) . ' ' . $type;
    }

    $pdo->exec(
        'CREATE TABLE IF NOT EXISTS "devices" (' .
        implode(",\n", $deviceColumns) .
        ')'
    );

    $historyColumns = [
        '"id" INTEGER PRIMARY KEY AUTOINCREMENT',
        '"mac" TEXT NOT NULL',
        '"received_at" TEXT NOT NULL',
        '"is_initial" INTEGER NOT NULL DEFAULT 0',
    ];

    foreach ($types as $column => $type) {
        $historyColumns[] =
            sqliteQuoteIdentifier('old_' . $column) . ' ' . $type;
        $historyColumns[] =
            sqliteQuoteIdentifier('new_' . $column) . ' ' . $type;
    }

    $historyColumns[] =
        'FOREIGN KEY ("mac") REFERENCES "devices" ("mac") ON DELETE CASCADE';

    $pdo->exec(
        'CREATE TABLE IF NOT EXISTS "device_changes" (' .
        implode(",\n", $historyColumns) .
        ')'
    );

    $pdo->exec(
        'CREATE INDEX IF NOT EXISTS "idx_device_changes_mac_time" ' .
        'ON "device_changes" ("mac", "received_at")'
    );

    return $pdo;
}

function sqliteEnsureColumn(PDO $pdo, string $table, string $column, string $type): void
{
    $tableName = sqliteQuoteIdentifier($table);
    $columnName = sqliteQuoteIdentifier($column);

    $existing = [];
    $rows = $pdo->query('PRAGMA table_info(' . $tableName . ')');

    foreach ($rows as $row) {
        $existing[$row['name']] = true;
    }

    if (!isset($existing[$column])) {
        $pdo->exec(
            'ALTER TABLE ' . $tableName .
            ' ADD COLUMN ' . $columnName . ' ' . $type
        );
    }
}

function sqliteInsertRow(PDO $pdo, string $table, array $row): void
{
    $columns = array_keys($row);
    $quotedColumns = array_map('sqliteQuoteIdentifier', $columns);
    $placeholders = [];

    foreach ($columns as $i => $_column) {
        $placeholders[] = ':p' . $i;
    }

    $sql = 'INSERT INTO ' . sqliteQuoteIdentifier($table) .
        ' (' . implode(', ', $quotedColumns) . ')' .
        ' VALUES (' . implode(', ', $placeholders) . ')';

    $statement = $pdo->prepare($sql);

    foreach (array_values($row) as $i => $value) {
        $statement->bindValue(':p' . $i, $value);
    }

    $statement->execute();
}

function sqliteWriteHistory(
    PDO $pdo,
    string $mac,
    string $receivedAt,
    array $changes,
    bool $isInitial
): void {
    if (!$changes) {
        return;
    }

    $row = [
        'mac'        => $mac,
        'received_at'=> $receivedAt,
        'is_initial' => $isInitial ? 1 : 0,
    ];

    foreach ($changes as $field => $pair) {
        $row['old_' . $field] = $pair['old'];
        $row['new_' . $field] = $pair['new'];
    }

    sqliteInsertRow($pdo, 'device_changes', $row);
}

/**
 * Save a decoded status packet after its security checks have passed.
 */
 
function get_sqlite_pdo() {
    $dbPath = __DIR__ . '/devices.sqlite';
    $pdo = new PDO('sqlite:' . $dbPath);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    return $pdo;
}

// ایجاد ساختار جداول در صورت عدم وجود
function init_sqlite_tables() {
    $pdo = get_sqlite_pdo();
    
    // جدول اصلی دیوایس‌ها (آخرین کانفیگ و زمان بر اساس مک)
    $pdo->exec("CREATE TABLE IF NOT EXISTS devices (
        mac TEXT PRIMARY KEY,
        first_seen TEXT,
        last_seen TEXT,
        ip TEXT,
        device_type TEXT,
        device_info_2 TEXT,
        relay_count INTEGER,
        touch_count INTEGER,
        timer_count INTEGER,
        relay_1 INTEGER,
        relay_2 INTEGER,
        relay_3 INTEGER,
        relay_4 INTEGER,
        relay_5 INTEGER,
        relay_6 INTEGER,
        relay_7 INTEGER,
        relay_8 INTEGER
    )");

    // جدول تغییرات پارامترها
    $pdo->exec("CREATE TABLE IF NOT EXISTS device_changes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        mac TEXT,
        received_at TEXT,
        is_initial INTEGER,
        parameter_name TEXT,
        old_value TEXT,
        new_value TEXT
    )");
}

function sqliteSaveStatus(array $packetData) {
    init_sqlite_tables();
    $pdo = get_sqlite_pdo();

    $mac         = $packetData['mac'] ?? '';
    if (empty($mac)) return;

    $receivedAt  = $packetData['received_at'] ?? date('Y-m-d H:i:s');
    $ip          = $packetData['ip'] ?? '';
    $deviceType  = $packetData['device_type'] ?? '';
    $deviceInfo2 = $packetData['device_info_2'] ?? '';
    $relayCount  = $packetData['relay_count'] ?? 0;
    $touchCount  = $packetData['touch_count'] ?? 0;
    $timerCount  = $packetData['timer_count'] ?? 0;

    // استخراج وضعیت رله‌ها (فرض آرایه یا مقادیر عددی رله ۱ تا ۸)
    $relays = $packetData['relays'] ?? [];
    $r1 = $relays[0] ?? 0;
    $r2 = $relays[1] ?? 0;
    $r3 = $relays[2] ?? 0;
    $r4 = $relays[3] ?? 0;
    $r5 = $relays[4] ?? 0;
    $r6 = $relays[5] ?? 0;
    $r7 = $relays[6] ?? 0;
    $r8 = $relays[7] ?? 0;

    // ۱. بررسی اینکه آیا این مک قبلاً وجود دارد یا خیر
    $stmt = $pdo->prepare("SELECT * FROM devices WHERE mac = ?");
    $stmt->execute([$mac]);
    $oldDevice = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$oldDevice) {
        // الف) اگر کلا مک ذخیره نشده: مک و تمام تنظیمات و زمان ثبت شوند
        $insertSql = "INSERT INTO devices 
            (mac, first_seen, last_seen, ip, device_type, device_info_2, relay_count, touch_count, timer_count, relay_1, relay_2, relay_3, relay_4, relay_5, relay_6, relay_7, relay_8) 
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        
        $pdo->prepare($insertSql)->execute([
            $mac, $receivedAt, $receivedAt, $ip, $deviceType, $deviceInfo2, 
            $relayCount, $touchCount, $timerCount, $r1, $r2, $r3, $r4, $r5, $r6, $r7, $r8
        ]);

        // ثبت اولین ورود به عنوان ثبت اولیه در جدول تغییرات
        $pdo->prepare("INSERT INTO device_changes (mac, received_at, is_initial, parameter_name, old_value, new_value) VALUES (?, ?, 1, 'REGISTRATION', NULL, ?)")
            ->execute([$mac, $receivedAt, 'Device registered']);

    } else {
        // ب) اگر قبلا بود: خواندن اطلاعات و آپدیت جدول ۱ با زمان جدید
        $updateSql = "UPDATE devices SET 
            last_seen = ?, ip = ?, device_type = ?, device_info_2 = ?, 
            relay_count = ?, touch_count = ?, timer_count = ?, 
            relay_1 = ?, relay_2 = ?, relay_3 = ?, relay_4 = ?, 
            relay_5 = ?, relay_6 = ?, relay_7 = ?, relay_8 = ? 
            WHERE mac = ?";
        
        $pdo->prepare($updateSql)->execute([
            $receivedAt, $ip, $deviceType, $deviceInfo2, 
            $relayCount, $touchCount, $timerCount, 
            $r1, $r2, $r3, $r4, $r5, $r6, $r7, $r8, $mac
        ]);

        // ج) مقایسه مقادیر جدید با اطلاعات خوانده شده از بانک و ثبت مغایرت در جدول ۲
        $fieldsToCompare = [
            'ip' => $ip,
            'device_type' => $deviceType,
            'relay_1' => $r1, 'relay_2' => $r2, 'relay_3' => $r3, 'relay_4' => $r4,
            'relay_5' => $r5, 'relay_6' => $r6, 'relay_7' => $r7, 'relay_8' => $r8
        ];

        $changeStmt = $pdo->prepare("INSERT INTO device_changes (mac, received_at, is_initial, parameter_name, old_value, new_value) VALUES (?, ?, 0, ?, ?, ?)");

        foreach ($fieldsToCompare as $field => $newValue) {
            $oldValue = $oldDevice[$field] ?? '';
            if ((string)$oldValue !== (string)$newValue) {
                $changeStmt->execute([$mac, $receivedAt, $field, $oldValue, $newValue]);
            }
        }
    }
}
