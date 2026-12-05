<?php
/*
 * test.php
 *
 * PHP 7.4+، افزونه PDO_SQLITE و PHP نسخه 64 بیتی لازم است.
 * فایل را UTF-8 بدون BOM ذخیره کنید.
 *
 * دستگاه فقط در صورت داشتن MAC ثبت‌شده در device_secrets.php
 * و HMAC معتبر، اجازه درج/ویرایش در دیتابیس را دارد.
 */

declare(strict_types=1);

error_reporting(E_ALL);
ini_set('display_errors', '0');
ini_set('log_errors', '1');
date_default_timezone_set('Asia/Tehran');

define('BASE_DIR', __DIR__);

/*
 * بهتر است این مسیر خارج از پوشه قابل دسترسی وب باشد.
 * در صورت نیاز، مسیر را متناسب با هاست خود تغییر دهید.
 */
define('DB_FILE', dirname(BASE_DIR) . '/devices_database.sqlite');

define('OLD_STATE_FILE', BASE_DIR . '/devices_state.json');
define('OLD_HISTORY_FILE', BASE_DIR . '/packets_history.json');
define('MAX_HISTORY', 200);
define('ALLOW_LEGACY_POST', true);

/*
 * پیش از استفاده از ?set و ?last یک کلید طولانی و محرمانه بگذارید.
 * تا زمانی که خالی باشد، دسترسی مدیریتی غیرفعال است.
 */
define('ADMIN_KEY', '');

ini_set('error_log', BASE_DIR . '/error_log');

function respond(int $status, string $body, string $type = 'text/plain'): void
{
    while (ob_get_level() > 0) {
        ob_end_clean();
    }

    http_response_code($status);
    header('Content-Type: ' . $type . '; charset=UTF-8');
    header('Cache-Control: no-store');
    header('Content-Length: ' . strlen($body));
    echo $body;
    exit;
}

function fail(int $status, string $code, string $extra = ''): void
{
    respond(
        $status,
        'ERROR;CODE=' . $code . ($extra !== '' ? ';' . $extra : '')
    );
}

function reject_transaction(
    PDO $db,
    int $status,
    string $code,
    string $extra = ''
): void {
    $db->exec('ROLLBACK');
    fail($status, $code, $extra);
}

function json_text($value): string
{
    $json = json_encode(
        $value,
        JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
    );

    if ($json === false) {
        throw new RuntimeException('JSON encoding failed');
    }

    return $json;
}

function json_map(?string $value): array
{
    if ($value === null || $value === '') {
        return array();
    }

    $data = json_decode($value, true);

    if (json_last_error() !== JSON_ERROR_NONE || !is_array($data)) {
        throw new RuntimeException('Invalid stored JSON');
    }

    return $data;
}

function decimal_compare(string $a, string $b): int
{
    $a = ltrim($a, '0');
    $b = ltrim($b, '0');

    if ($a === '') {
        $a = '0';
    }

    if ($b === '') {
        $b = '0';
    }

    if (strlen($a) !== strlen($b)) {
        return strlen($a) < strlen($b) ? -1 : 1;
    }

    return strcmp($a, $b);
}

function valid_counter($counter): bool
{
    return is_string($counter)
        && preg_match('/^[1-9][0-9]{0,19}$/D', $counter) === 1
        && decimal_compare($counter, '18446744073709551615') <= 0;
}

function decode_channels(int $code): int
{
    $map = array(0 => 4, 1 => 8, 2 => 16);
    return $map[$code] ?? 0;
}

function read_hex(array $post, string $name, int $bytes): string
{
    if (!isset($post[$name]) || !is_string($post[$name])) {
        fail(400, 'MISSING_FIELD', 'FIELD=' . $name);
    }

    $value = $post[$name];

    if (
        strlen($value) !== $bytes * 2
        || preg_match('/^[0-9a-fA-F]+$/D', $value) !== 1
    ) {
        fail(400, 'BAD_HEX_FIELD', 'FIELD=' . $name);
    }

    $decoded = hex2bin($value);

    if ($decoded === false) {
        fail(400, 'BAD_HEX_FIELD', 'FIELD=' . $name);
    }

    return $decoded;
}

function bitmap_array(string $raw, int $offset, int $count): array
{
    $result = array();

    for ($i = 0; $i < $count; $i++) {
        $result[] = (ord($raw[$offset + ($i >> 3)]) >> ($i & 7)) & 1;
    }

    return $result;
}

function u24le(string $raw, int $offset): int
{
    return ord($raw[$offset])
        | (ord($raw[$offset + 1]) << 8)
        | (ord($raw[$offset + 2]) << 16);
}

function u32le(string $raw, int $offset): int
{
    return ord($raw[$offset])
        + ord($raw[$offset + 1]) * 256
        + ord($raw[$offset + 2]) * 65536
        + ord($raw[$offset + 3]) * 16777216;
}

function parse_packet(string $raw): array
{
    $length = strlen($raw);

    if ($length < 15) {
        fail(400, 'SHORT_PACKET', 'LENGTH=' . $length);
    }

    $mac = strtoupper(implode(
        ':',
        str_split(bin2hex(substr($raw, 0, 6)), 2)
    ));

    $ip = ord($raw[6]) . '.'
        . ord($raw[7]) . '.'
        . ord($raw[8]) . '.'
        . ord($raw[9]);

    $info = ord($raw[10]);
    $info2 = ord($raw[11]);

    $relayCap = ($info >> 4) & 3;
    $touchCap = ($info >> 6) & 3;
    $relayCount = decode_channels($relayCap);
    $touchCount = decode_channels($touchCap);

    if ($relayCount === 0 || $touchCount === 0) {
        fail(400, 'UNSUPPORTED_CAPABILITY');
    }

    $relayBytes = ($relayCount + 7) >> 3;
    $touchBytes = ($touchCount + 7) >> 3;

    $relayOffset = 12;
    $touchOffset = $relayOffset + $relayBytes;
    $countOffset = $touchOffset + $touchBytes;
    $headerLength = $countOffset + 1;

    if ($length < $headerLength) {
        fail(400, 'SHORT_PACKET', 'LENGTH=' . $length);
    }

    $timerCount = ord($raw[$countOffset]);

    if ($timerCount > 32) {
        fail(400, 'TOO_MANY_TIMERS');
    }

    $legacyLength = $headerLength + $timerCount * 12;
    $newLength = $legacyLength + $relayCount * 4;

    if ($length !== $legacyLength && $length !== $newLength) {
        fail(400, 'BAD_LENGTH', 'RECEIVED=' . $length);
    }

    $hasAckver = ($length === $newLength);
    $relays = bitmap_array($raw, $relayOffset, $relayCount);
    $touches = bitmap_array($raw, $touchOffset, $touchCount);

    $timers = array();

    for ($i = 0; $i < $timerCount; $i++) {
        $o = $headerLength + $i * 12;
        $id = ord($raw[$o]);
        $typeStatus = ord($raw[$o + 1]);
        $weekMask = ord($raw[$o + 2]);

        $timers[] = array(
            'index'         => $i,
            'relay_id'      => ($id >> 4) & 15,
            'timer_id'      => $id & 15,
            'type'          => $typeStatus & 15,
            'status'        => ($typeStatus >> 4) & 15,
            'daily'         => ($weekMask & 0x80) !== 0,
            'week_mask'     => $weekMask & 0x7F,
            'week_mask_raw' => $weekMask,
            'start_hour'    => ord($raw[$o + 3]),
            'start_minute'  => ord($raw[$o + 4]),
            'time_on'       => u24le($raw, $o + 5),
            'time_off'      => u24le($raw, $o + 8),
            'count'         => ord($raw[$o + 11]),
        );
    }

    $ackVersions = array();

    if ($hasAckver) {
        for ($i = 0; $i < $relayCount; $i++) {
            $ackVersions[] = (string) u32le(
                $raw,
                $legacyLength + $i * 4
            );
        }
    }

    return array(
        'mac'           => $mac,
        'ip'            => $ip,
        'device_info'   => $info,
        'device_info_2' => $info2,
        'device_type'   => $info & 15,
        'relay_cap'     => $relayCap,
        'touch_cap'     => $touchCap,
        'relay_count'   => $relayCount,
        'touch_count'   => $touchCount,
        'relays'        => $relays,
        'touches'       => $touches,
        'timer_count'   => $timerCount,
        'timers'        => $timers,
        'has_ackver'    => $hasAckver,
        'ack_versions'  => $ackVersions,
    );
}

function device_columns(): array
{
    $columns = array(
        'mac'                 => 'TEXT PRIMARY KEY',
        'ip'                  => "TEXT NOT NULL DEFAULT ''",
        'device_info'         => 'INTEGER NOT NULL DEFAULT 0',
        'device_info_2'       => 'INTEGER NOT NULL DEFAULT 0',
        'device_type'         => 'INTEGER NOT NULL DEFAULT 0',
        'relay_cap'           => 'INTEGER NOT NULL DEFAULT 0',
        'touch_cap'           => 'INTEGER NOT NULL DEFAULT 0',
        'relay_count'         => 'INTEGER NOT NULL DEFAULT 0',
        'touch_count'         => 'INTEGER NOT NULL DEFAULT 0',
        'relay_string'        => "TEXT NOT NULL DEFAULT ''",
        'touch_string'        => "TEXT NOT NULL DEFAULT ''",
        'relays_json'         => "TEXT NOT NULL DEFAULT '[]'",
        'touches_json'        => "TEXT NOT NULL DEFAULT '[]'",
        'timer_count'         => 'INTEGER NOT NULL DEFAULT 0',
        'timers_json'         => "TEXT NOT NULL DEFAULT '[]'",
        'has_ackver'          => 'INTEGER NOT NULL DEFAULT 0',
        'ack_versions_json'   => "TEXT NOT NULL DEFAULT '[]'",
        'reset_occurred'      => 'INTEGER NOT NULL DEFAULT 0',
        'poll_failure'        => 'INTEGER NOT NULL DEFAULT 0',
        'wifi_disconnected'   => 'INTEGER NOT NULL DEFAULT 0',
        'first_seen_date'     => "TEXT NOT NULL DEFAULT ''",
        'first_seen_timestamp'=> 'INTEGER NOT NULL DEFAULT 0',
        'last_seen_date'      => "TEXT NOT NULL DEFAULT ''",
        'last_seen_timestamp' => 'INTEGER NOT NULL DEFAULT 0',
        'change_count'        => 'INTEGER NOT NULL DEFAULT 0',
    );

    for ($i = 0; $i < 16; $i++) {
        $columns['relay_' . $i] = 'INTEGER';
    }

    return $columns;
}

function db(): PDO
{
    static $connection = null;

    if ($connection instanceof PDO) {
        return $connection;
    }

    if (PHP_INT_SIZE < 8) {
        throw new RuntimeException('64-bit PHP is required');
    }

    $connection = new PDO(
        'sqlite:' . DB_FILE,
        null,
        null,
        array(
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        )
    );

    $connection->exec('PRAGMA busy_timeout = 5000');
    $connection->exec('PRAGMA journal_mode = WAL');

    $definitions = device_columns();
    $parts = array();

    foreach ($definitions as $name => $definition) {
        $parts[] = $name . ' ' . $definition;
    }

    $connection->exec(
        'CREATE TABLE IF NOT EXISTS devices ('
        . implode(', ', $parts)
        . ')'
    );

    /*
     * افزودن ستون‌های غایب در صورتی که devices_database.sqlite
     * از نسخه قدیمی‌تری باقی مانده باشد؛ داده‌های قبلی حذف نمی‌شوند.
     */
    $existingColumns = array();

    foreach ($connection->query('PRAGMA table_info(devices)') as $column) {
        $existingColumns[$column['name']] = true;
    }

    if (!isset($existingColumns['mac'])) {
        throw new RuntimeException('Existing devices table has no mac column');
    }

    foreach ($definitions as $name => $definition) {
        if (!isset($existingColumns[$name])) {
            $connection->exec(
                'ALTER TABLE devices ADD COLUMN '
                . $name . ' ' . $definition
            );
        }
    }

    // اگر جدول از قبل وجود داشته، باز هم یکتابودن MAC اعمال می‌شود.
    $connection->exec(
        'CREATE UNIQUE INDEX IF NOT EXISTS devices_mac_unique '
        . 'ON devices(mac)'
    );

    $connection->exec(
        'CREATE TABLE IF NOT EXISTS device_change_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mac TEXT NOT NULL,
            field_name TEXT NOT NULL,
            old_value TEXT,
            new_value TEXT,
            changed_at TEXT NOT NULL,
            changed_timestamp INTEGER NOT NULL
        )'
    );

    $connection->exec(
        'CREATE INDEX IF NOT EXISTS change_log_mac_id
         ON device_change_log(mac, id)'
    );

    $connection->exec(
        'CREATE TABLE IF NOT EXISTS packet_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mac TEXT NOT NULL,
            received_at TEXT NOT NULL,
            received_timestamp INTEGER NOT NULL,
            counter TEXT,
            signature_hex TEXT NOT NULL,
            raw_hex TEXT NOT NULL,
            remote_ip TEXT NOT NULL,
            remote_port TEXT NOT NULL,
            user_agent TEXT NOT NULL,
            packet_length INTEGER NOT NULL,
            record_json TEXT NOT NULL
        )'
    );

    $connection->exec(
        'CREATE TABLE IF NOT EXISTS device_runtime (
            mac TEXT PRIMARY KEY,
            reported TEXT NOT NULL,
            ip TEXT NOT NULL,
            last_seen INTEGER NOT NULL,
            desired TEXT,
            last_counter TEXT,
            relay_commands TEXT NOT NULL DEFAULT \'{}\',
            relay_next_version TEXT NOT NULL DEFAULT \'{}\'
        )'
    );

    $connection->exec(
        'CREATE TABLE IF NOT EXISTS app_meta (
            meta_key TEXT PRIMARY KEY,
            meta_value TEXT NOT NULL
        )'
    );

    import_old_state($connection);

    return $connection;
}

function import_old_state(PDO $db): void
{
    $db->exec('BEGIN IMMEDIATE');

    try {
        $check = $db->prepare(
            'SELECT meta_value FROM app_meta WHERE meta_key = ?'
        );
        $check->execute(array('state_json_imported'));
        $alreadyImported = $check->fetchColumn();

        if ($alreadyImported === false && is_file(OLD_STATE_FILE)) {
            $raw = file_get_contents(OLD_STATE_FILE);

            if ($raw === false) {
                throw new RuntimeException('Cannot read old state file');
            }

            $all = json_decode($raw, true);

            if (
                json_last_error() !== JSON_ERROR_NONE
                || !is_array($all)
            ) {
                throw new RuntimeException('Old state JSON is invalid');
            }

            $insert = $db->prepare(
                'INSERT OR IGNORE INTO device_runtime
                 (mac, reported, ip, last_seen, desired,
                  last_counter, relay_commands, relay_next_version)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
            );

            foreach ($all as $mac => $entry) {
                if (
                    !is_string($mac)
                    || preg_match(
                        '/^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$/D',
                        $mac
                    ) !== 1
                    || !is_array($entry)
                ) {
                    continue;
                }

                $reported = $entry['reported'] ?? '';

                if (
                    !is_string($reported)
                    || preg_match('/^[01]{1,16}$/D', $reported) !== 1
                ) {
                    /*
                     * وجود شمارنده بدون وضعیت معتبر را بی‌سروصدا
                     * دور نمی‌اندازیم؛ این کار حفاظت replay را می‌شکند.
                     */
                    if (isset($entry['last_counter'])) {
                        throw new RuntimeException(
                            'Invalid old runtime for ' . $mac
                        );
                    }

                    continue;
                }

                $lastCounter = $entry['last_counter'] ?? null;

                if (
                    $lastCounter !== null
                    && !valid_counter((string) $lastCounter)
                ) {
                    throw new RuntimeException(
                        'Invalid old counter for ' . $mac
                    );
                }

                $insert->execute(array(
                    strtoupper($mac),
                    $reported,
                    (string) ($entry['ip'] ?? ''),
                    (int) ($entry['last_seen'] ?? 0),
                    isset($entry['desired'])
                        && is_string($entry['desired'])
                        ? $entry['desired']
                        : null,
                    $lastCounter === null
                        ? null
                        : (string) $lastCounter,
                    json_text(
                        is_array($entry['relay_commands'] ?? null)
                            ? $entry['relay_commands']
                            : array()
                    ),
                    json_text(
                        is_array($entry['relay_next_version'] ?? null)
                            ? $entry['relay_next_version']
                            : array()
                    ),
                ));
            }
        }

        if ($alreadyImported === false) {
            $mark = $db->prepare(
                'INSERT INTO app_meta (meta_key, meta_value)
                 VALUES (?, ?)'
            );
            $mark->execute(array('state_json_imported', '1'));
        }

        $db->exec('COMMIT');
    } catch (Throwable $e) {
        $db->exec('ROLLBACK');
        throw $e;
    }
}

function runtime(PDO $db, string $mac): ?array
{
    $query = $db->prepare(
        'SELECT * FROM device_runtime WHERE mac = ?'
    );
    $query->execute(array($mac));

    $row = $query->fetch();

    if ($row === false) {
        return null;
    }

    $row['relay_commands'] = json_map($row['relay_commands']);
    $row['relay_next_version'] = json_map(
        $row['relay_next_version']
    );

    return $row;
}

function save_runtime(PDO $db, array $entry): void
{
    $query = $db->prepare(
        'INSERT INTO device_runtime
         (mac, reported, ip, last_seen, desired,
          last_counter, relay_commands, relay_next_version)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(mac) DO UPDATE SET
            reported = excluded.reported,
            ip = excluded.ip,
            last_seen = excluded.last_seen,
            desired = excluded.desired,
            last_counter = excluded.last_counter,
            relay_commands = excluded.relay_commands,
            relay_next_version = excluded.relay_next_version'
    );

    $query->execute(array(
        $entry['mac'],
        $entry['reported'],
        $entry['ip'],
        $entry['last_seen'],
        $entry['desired'],
        $entry['last_counter'],
        json_text($entry['relay_commands']),
        json_text($entry['relay_next_version']),
    ));
}

function device_snapshot(array $p): array
{
    $info2 = $p['device_info_2'];

    $snapshot = array(
        'ip'                => $p['ip'],
        'device_info'       => $p['device_info'],
        'device_info_2'     => $info2,
        'device_type'       => $p['device_type'],
        'relay_cap'         => $p['relay_cap'],
        'touch_cap'         => $p['touch_cap'],
        'relay_count'       => $p['relay_count'],
        'touch_count'       => $p['touch_count'],
        'relay_string'      => implode('', $p['relays']),
        'touch_string'      => implode('', $p['touches']),
        'relays_json'       => json_text($p['relays']),
        'touches_json'      => json_text($p['touches']),
        'timer_count'       => $p['timer_count'],
        'timers_json'       => json_text($p['timers']),
        'has_ackver'        => $p['has_ackver'] ? 1 : 0,
        'ack_versions_json' => json_text($p['ack_versions']),
        'reset_occurred'    => ($info2 & 0x10) ? 1 : 0,
        'poll_failure'      => ($info2 & 0x20) ? 1 : 0,
        'wifi_disconnected' => ($info2 & 0x40) ? 1 : 0,
    );

    for ($i = 0; $i < 16; $i++) {
        $snapshot['relay_' . $i] = $p['relays'][$i] ?? null;
    }

    return $snapshot;
}

function sync_device(
    PDO $db,
    array $p,
    int $now,
    string $date
): void {
    $mac = $p['mac'];
    $snapshot = device_snapshot($p);

    $select = $db->prepare('SELECT * FROM devices WHERE mac = ?');
    $select->execute(array($mac));
    $old = $select->fetch();

    if ($old === false) {
        $values = array_merge(
            array('mac' => $mac),
            $snapshot,
            array(
                'first_seen_date' => $date,
                'first_seen_timestamp' => $now,
                'last_seen_date' => $date,
                'last_seen_timestamp' => $now,
                'change_count' => 0,
            )
        );

        $names = array_keys($values);
        $placeholders = array_fill(0, count($names), '?');

        $insert = $db->prepare(
            'INSERT INTO devices ('
            . implode(', ', $names)
            . ') VALUES ('
            . implode(', ', $placeholders)
            . ')'
        );

        $insert->execute(array_values($values));
        return;
    }

    $changes = array();

    foreach ($snapshot as $field => $newValue) {
        $oldValue = $old[$field] ?? null;

        if (
            $oldValue === null
                ? $newValue !== null
                : (
                    $newValue === null
                    || (string) $oldValue !== (string) $newValue
                )
        ) {
            $changes[$field] = array($oldValue, $newValue);
        }
    }

    if (count($changes) === 0) {
        /*
         * شرط اصلی درخواست: در نبود تغییر، هیچ ستون دیگری
         * از رکورد اصلی دستگاه به‌روزرسانی نمی‌شود.
         */
        $update = $db->prepare(
            'UPDATE devices
             SET last_seen_date = ?,
                 last_seen_timestamp = ?
             WHERE mac = ?'
        );
        $update->execute(array($date, $now, $mac));
        return;
    }

    /*
     * اگر تغییری باشد، کل snapshot جدید در رکورد اصلی جایگزین
     * می‌شود؛ شمارنده تغییر، برای این بسته فقط یک بار زیاد می‌شود.
     */
    $sets = array();
    $values = array();

    foreach ($snapshot as $field => $value) {
        $sets[] = $field . ' = ?';
        $values[] = $value;
    }

    $sets[] = 'last_seen_date = ?';
    $values[] = $date;

    $sets[] = 'last_seen_timestamp = ?';
    $values[] = $now;

    $sets[] = 'change_count = change_count + 1';
    $values[] = $mac;

    $update = $db->prepare(
        'UPDATE devices SET '
        . implode(', ', $sets)
        . ' WHERE mac = ?'
    );
    $update->execute($values);

    $log = $db->prepare(
        'INSERT INTO device_change_log
         (mac, field_name, old_value, new_value,
          changed_at, changed_timestamp)
         VALUES (?, ?, ?, ?, ?, ?)'
    );

    foreach ($changes as $field => $pair) {
        $log->execute(array(
            $mac,
            $field,
            json_text($pair[0]),
            json_text($pair[1]),
            $date,
            $now,
        ));
    }
}

function save_packet_history(
    PDO $db,
    array $record,
    string $signatureHex
): void {
    $insert = $db->prepare(
        'INSERT INTO packet_history
         (mac, received_at, received_timestamp, counter,
          signature_hex, raw_hex, remote_ip, remote_port,
          user_agent, packet_length, record_json)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
    );

    $insert->execute(array(
        $record['mac'],
        $record['received_at'],
        $record['timestamp'],
        $record['counter'],
        $signatureHex,
        $record['raw_hex'],
        $record['remote_addr'],
        $record['remote_port'],
        $record['user_agent'],
        $record['packet_length'],
        json_text($record),
    ));

    // مانند فایل قدیمی، فقط ۲۰۰ بسته آخر نگه داشته می‌شوند.
    $delete = $db->prepare(
        'DELETE FROM packet_history
         WHERE id NOT IN (
             SELECT id FROM packet_history
             ORDER BY id DESC LIMIT ?
         )'
    );
    $delete->bindValue(1, MAX_HISTORY, PDO::PARAM_INT);
    $delete->execute();
}

function device_secret(string $mac): string
{
    $file = BASE_DIR . '/device_secrets.php';

    if (!is_file($file)) {
        throw new RuntimeException('device_secrets.php is missing');
    }

    $secrets = require $file;

    if (!is_array($secrets) || !isset($secrets[$mac])) {
        fail(401, 'UNKNOWN_DEVICE');
    }

    $hex = $secrets[$mac];

    if (
        !is_string($hex)
        || preg_match('/^[0-9a-fA-F]{64}$/D', $hex) !== 1
    ) {
        fail(500, 'INVALID_DEVICE_SECRET');
    }

    return hex2bin($hex);
}

function queue_commands(array &$entry, string $desired): bool
{
    $reported = $entry['reported'];

    if (
        strlen($reported) !== strlen($desired)
        || preg_match('/^[01]{1,16}$/D', $reported) !== 1
    ) {
        return false;
    }

    $next = $entry['relay_next_version'];
    $commands = $entry['relay_commands'];
    $now = time();

    for ($ch = 0; $ch < strlen($desired); $ch++) {
        if ($desired[$ch] === $reported[$ch]) {
            continue;
        }

        $last = (string) ($next[$ch] ?? '0');

        if (
            preg_match('/^(0|[1-9][0-9]{0,9})$/D', $last) !== 1
            || decimal_compare($last, '4294967295') >= 0
        ) {
            return false;
        }

        $version = (string) ((int) $last + 1);
        $next[$ch] = $version;

        $commands[$ch] = array(
            'version' => $version,
            'state' => (int) $desired[$ch],
            'pending' => true,
            'created_at' => $now,
        );
    }

    // فقط وقتی همه کانال‌ها معتبر بودند، تغییرات اعمال می‌شود.
    $entry['relay_next_version'] = $next;
    $entry['relay_commands'] = $commands;
    return true;
}

function clear_commands(array &$entry, int $now): void
{
    foreach ($entry['relay_commands'] as $ch => $command) {
        if (is_array($command) && !empty($command['pending'])) {
            $entry['relay_commands'][$ch]['pending'] = false;
            $entry['relay_commands'][$ch]['cleared_at'] = $now;
        }
    }
}

function handle_relay_push(array $post): void
{
    if (
        !isset($post['MAC'])
        || !is_string($post['MAC'])
        || preg_match('/^[0-9a-fA-F]{12}$/D', $post['MAC']) !== 1
    ) {
        fail(400, 'BAD_MAC');
    }

    if (
        !isset($post['CHANNEL'])
        || !is_string($post['CHANNEL'])
        || preg_match('/^(0|[1-9][0-9]?)$/D', $post['CHANNEL']) !== 1
    ) {
        fail(400, 'BAD_CHANNEL');
    }

    if (
        !isset($post['STATE'])
        || !is_string($post['STATE'])
        || preg_match('/^[01]$/D', $post['STATE']) !== 1
    ) {
        fail(400, 'BAD_STATE');
    }

    if (!valid_counter($post['COUNTER'] ?? null)) {
        fail(400, 'BAD_COUNTER');
    }

    if (
        !isset($post['SIGNATURE'])
        || !is_string($post['SIGNATURE'])
        || preg_match('/^[0-9a-fA-F]{64}$/D', $post['SIGNATURE']) !== 1
    ) {
        fail(400, 'BAD_SIGNATURE');
    }

    $macHex = strtoupper($post['MAC']);
    $macRaw = hex2bin($macHex);
    $mac = implode(':', str_split($macHex, 2));

    $channel = (int) $post['CHANNEL'];
    $state = (int) $post['STATE'];
    $counter = $post['COUNTER'];
    $signature = hex2bin($post['SIGNATURE']);
    $secret = device_secret($mac);

    $payload = $macRaw . chr($channel) . chr($state);
    $signed = "DEVICE_TO_SERVER\0"
        . $counter . "\0"
        . $payload;

    $expected = hash_hmac('sha256', $signed, $secret, true);

    if (!hash_equals($expected, $signature)) {
        fail(401, 'INVALID_HMAC');
    }

    $db = db();
    $db->exec('BEGIN IMMEDIATE');

    try {
        $entry = runtime($db, $mac);

        if ($entry === null) {
            reject_transaction($db, 409, 'NO_DEVICE_STATE');
        }

        $previous = $entry['last_counter'];

        if (
            $previous !== null
            && (
                !valid_counter((string) $previous)
                || decimal_compare($counter, (string) $previous) <= 0
            )
        ) {
            reject_transaction(
                $db,
                409,
                'REPLAY_OR_STALE_COUNTER',
                'LAST_COUNTER=' . $previous
            );
        }

        $reported = $entry['reported'];

        if (
            preg_match('/^[01]{1,16}$/D', $reported) !== 1
            || $channel >= strlen($reported)
        ) {
            reject_transaction($db, 400, 'BAD_CHANNEL');
        }

        $reported[$channel] = (string) $state;
        $entry['reported'] = $reported;

        $desired = $entry['desired'];

        if (
            is_string($desired)
            && strlen($desired) === strlen($reported)
            && preg_match('/^[01]+$/D', $desired) === 1
        ) {
            $desired[$channel] = (string) $state;
            $entry['desired'] =
                $desired === $reported ? null : $desired;
        } else {
            $entry['desired'] = null;
        }

        // تغییر محلی دستگاه، فرمان معوق همان کانال را خنثی می‌کند.
        if (isset($entry['relay_commands'][$channel])) {
            $entry['relay_commands'][$channel]['pending'] = false;
            $entry['relay_commands'][$channel]['cleared_at'] = time();
        }

        $entry['last_seen'] = time();
        $entry['last_counter'] = $counter;

        save_runtime($db, $entry);
        $db->exec('COMMIT');
    } catch (Throwable $e) {
        try {
            $db->exec('ROLLBACK');
        } catch (Throwable $ignored) {
        }

        throw $e;
    }

    $responseSigned = "SERVER_TO_DEVICE\0"
        . $counter . "\0"
        . $reported;

    $responseSignature = strtoupper(bin2hex(hash_hmac(
        'sha256',
        $responseSigned,
        $secret,
        true
    )));

    respond(
        200,
        'COUNTER=' . $counter
        . '&RELAY=' . $reported
        . '&SIGNATURE=' . $responseSignature
    );
}

function handle_status_post(array $post): void
{
    $macRaw = read_hex($post, 'MAC', 6);
    $ipRaw = read_hex($post, 'IP', 4);
    $deviceRaw = read_hex($post, 'DEVICE', 1);
    $deviceInfo2Raw = read_hex($post, 'DEVICE_INFO_2', 1);

    $deviceInfo = ord($deviceRaw[0]);
    $relayCount = decode_channels(($deviceInfo >> 4) & 3);
    $touchCount = decode_channels(($deviceInfo >> 6) & 3);

    if ($relayCount === 0 || $touchCount === 0) {
        fail(400, 'UNSUPPORTED_CAPABILITY');
    }

    $relayRaw = read_hex(
        $post,
        'RELAY',
        ($relayCount + 7) >> 3
    );

    $touchRaw = read_hex(
        $post,
        'TOUCH',
        ($touchCount + 7) >> 3
    );

    if (
        !isset($post['TIMER_COUNT'])
        || !is_string($post['TIMER_COUNT'])
        || preg_match(
            '/^(0|[1-9][0-9]{0,2})$/D',
            $post['TIMER_COUNT']
        ) !== 1
    ) {
        fail(400, 'BAD_TIMER_COUNT');
    }

    $timerCount = (int) $post['TIMER_COUNT'];

    if ($timerCount > 32) {
        fail(400, 'TOO_MANY_TIMERS');
    }

    $timersRaw = '';

    for ($i = 0; $i < $timerCount; $i++) {
        $timersRaw .= read_hex($post, 'TIMER' . $i, 12);
    }

    $hasAckver = array_key_exists('ACKVER', $post);
    $ackRaw = $hasAckver
        ? read_hex($post, 'ACKVER', $relayCount * 4)
        : '';

    $signature = read_hex($post, 'SIGNATURE', 32);
    $useCounter = array_key_exists('COUNTER', $post);
    $counter = $useCounter ? $post['COUNTER'] : null;

    if ($useCounter && !valid_counter($counter)) {
        fail(400, 'BAD_COUNTER');
    }

    if (!$useCounter && !ALLOW_LEGACY_POST) {
        fail(400, 'COUNTER_REQUIRED');
    }

    if ($hasAckver && !$useCounter) {
        fail(400, 'COUNTER_REQUIRED');
    }

    $payload = $macRaw
        . $ipRaw
        . $deviceRaw
        . $deviceInfo2Raw
        . $relayRaw
        . $touchRaw
        . chr($timerCount)
        . $timersRaw
        . $ackRaw;

    $rawSigned = $payload . $signature;

    $mac = strtoupper(implode(
        ':',
        str_split(bin2hex($macRaw), 2)
    ));

    $secret = device_secret($mac);

    $signed = $useCounter
        ? "DEVICE_TO_SERVER\0" . $counter . "\0" . $payload
        : $payload;

    $expected = hash_hmac('sha256', $signed, $secret, true);

    if (!hash_equals($expected, $signature)) {
        fail(401, 'INVALID_HMAC');
    }

    $p = parse_packet($payload);
    $now = time();
    $date = date('Y-m-d H:i:s', $now);
    $reported = implode('', $p['relays']);

    $record = array_merge(
        array(
            'received_at' => $date,
            'timestamp' => $now,
            'remote_addr' =>
                (string) ($_SERVER['REMOTE_ADDR'] ?? ''),
            'remote_port' =>
                (string) ($_SERVER['REMOTE_PORT'] ?? ''),
            'user_agent' =>
                (string) ($_SERVER['HTTP_USER_AGENT'] ?? ''),
            'packet_length' => strlen($rawSigned),
            'raw_hex' => strtoupper(bin2hex($rawSigned)),
            'signature_hex' =>
                strtoupper(bin2hex($signature)),
            'counter' => $counter,
            'relay_string' => $reported,
        ),
        $p
    );

    $db = db();
    $db->exec('BEGIN IMMEDIATE');

    try {
        $entry = runtime($db, $p['mac']);

        if ($entry === null) {
            $entry = array(
                'mac' => $p['mac'],
                'reported' => $reported,
                'ip' => $p['ip'],
                'last_seen' => 0,
                'desired' => null,
                'last_counter' => null,
                'relay_commands' => array(),
                'relay_next_version' => array(),
            );
        }

        $previous = $entry['last_counter'];

        if (
            $useCounter
            && $previous !== null
            && (
                !valid_counter((string) $previous)
                || decimal_compare(
                    $counter,
                    (string) $previous
                ) <= 0
            )
        ) {
            reject_transaction(
                $db,
                409,
                'REPLAY_OR_STALE_COUNTER',
                'LAST_COUNTER=' . $previous
            );
        }

        $stale = (int) $entry['last_seen'] <= 0
            || $now - (int) $entry['last_seen'] > 20;

        $recovery = ($p['device_info_2'] & 0x70) !== 0;

        if ($stale || $recovery) {
            $entry['desired'] = null;
            clear_commands($entry, $now);
        }

        $response = $reported;
        $commandVersions = array_fill(
            0,
            $p['relay_count'],
            '0'
        );

        if ($p['has_ackver']) {
            // ACK فقط فرمانی را می‌بندد که نسخه‌اش دقیقاً برابر باشد.
            foreach ($p['ack_versions'] as $ch => $ackVersion) {
                if (
                    $ackVersion === '0'
                    || !isset($entry['relay_commands'][$ch])
                ) {
                    continue;
                }

                $command = $entry['relay_commands'][$ch];

                if (
                    !empty($command['pending'])
                    && isset($command['version'])
                    && (string) $command['version'] === $ackVersion
                ) {
                    $entry['relay_commands'][$ch]['pending'] = false;
                    $entry['relay_commands'][$ch]['acked_at'] = $now;
                }
            }

            $desiredFromCommands = $reported;

            for ($ch = 0; $ch < $p['relay_count']; $ch++) {
                $command = $entry['relay_commands'][$ch] ?? null;

                if (
                    !is_array($command)
                    || empty($command['pending'])
                    || !isset($command['version'], $command['state'])
                ) {
                    continue;
                }

                $version = (string) $command['version'];
                $state = (string) $command['state'];

                if (
                    preg_match(
                        '/^[1-9][0-9]{0,9}$/D',
                        $version
                    ) !== 1
                    || decimal_compare(
                        $version,
                        '4294967295'
                    ) > 0
                    || preg_match('/^[01]$/D', $state) !== 1
                ) {
                    continue;
                }

                $response[$ch] = $state;
                $desiredFromCommands[$ch] = $state;
                $commandVersions[$ch] = $version;
            }

            $entry['desired'] =
                $desiredFromCommands === $reported
                    ? null
                    : $desiredFromCommands;
        } else {
            // Firmware فاقد ACKVER همچنان از desired استفاده می‌کند.
            $desired = $entry['desired'];

            if (
                is_string($desired)
                && strlen($desired) === strlen($reported)
                && preg_match('/^[01]+$/D', $desired) === 1
            ) {
                if ($desired === $reported) {
                    $entry['desired'] = null;
                    clear_commands($entry, $now);
                } else {
                    $response = $desired;
                }
            } else {
                $entry['desired'] = null;
            }
        }

        $entry['reported'] = $reported;
        $entry['ip'] = $p['ip'];
        $entry['last_seen'] = $now;

        if ($useCounter) {
            $entry['last_counter'] = $counter;
        }

        /*
         * درج یا مقایسه رکورد بر اساس MAC، ثبت لاگ تغییرات،
         * ثبت تاریخچه و پذیرش Counter همگی در همین تراکنش‌اند.
         */
        sync_device($db, $p, $now, $date);
        save_runtime($db, $entry);
        save_packet_history(
            $db,
            $record,
            $record['signature_hex']
        );

        $db->exec('COMMIT');
    } catch (Throwable $e) {
        try {
            $db->exec('ROLLBACK');
        } catch (Throwable $ignored) {
        }

        throw $e;
    }

    header('X-Packet-Length: ' . strlen($rawSigned));
    header('X-Timer-Count: ' . $p['timer_count']);

    if (!$useCounter) {
        respond(200, $response);
    }

    if ($p['has_ackver']) {
        $cmdverText = implode(',', $commandVersions);

        $responseSigned = "SERVER_TO_DEVICE\0"
            . $counter . "\0"
            . $response . "\0"
            . $cmdverText;

        $responseSignature = strtoupper(bin2hex(hash_hmac(
            'sha256',
            $responseSigned,
            $secret,
            true
        )));

        respond(
            200,
            'COUNTER=' . $counter
            . '&RELAY=' . $response
            . '&CMDVER=' . $cmdverText
            . '&SIGNATURE=' . $responseSignature
        );
    }

    $responseSigned = "SERVER_TO_DEVICE\0"
        . $counter . "\0"
        . $response;

    $responseSignature = strtoupper(bin2hex(hash_hmac(
        'sha256',
        $responseSigned,
        $secret,
        true
    )));

    respond(
        200,
        'COUNTER=' . $counter
        . '&RELAY=' . $response
        . '&SIGNATURE=' . $responseSignature
    );
}

function handle_admin_get(): void
{
    $adminRequest = isset($_GET['set']) || isset($_GET['last']);

    if ($adminRequest) {
        $provided = $_GET['key'] ?? null;

        if (
            ADMIN_KEY === ''
            || !is_string($provided)
            || !hash_equals(ADMIN_KEY, $provided)
        ) {
            fail(403, 'FORBIDDEN');
        }
    }

    if (isset($_GET['set'])) {
        $mac = isset($_GET['mac']) && is_string($_GET['mac'])
            ? strtoupper(trim($_GET['mac']))
            : '';

        $set = is_string($_GET['set'])
            ? trim($_GET['set'])
            : '';

        if (
            preg_match(
                '/^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/D',
                $mac
            ) !== 1
        ) {
            fail(400, 'BAD_MAC');
        }

        if (
            $set !== 'clear'
            && preg_match('/^[01]{1,16}$/D', $set) !== 1
        ) {
            fail(400, 'BAD_STATE');
        }

        $db = db();
        $db->exec('BEGIN IMMEDIATE');

        try {
            $entry = runtime($db, $mac);
            $lastSeen = $entry === null
                ? 0
                : (int) $entry['last_seen'];

            $age = $lastSeen > 0
                ? max(0, time() - $lastSeen)
                : -1;

            if ($age < 0 || $age > 20) {
                reject_transaction(
                    $db,
                    409,
                    'DEVICE_STALE',
                    'AGE=' . $age
                );
            }

            if ($set === 'clear') {
                $entry['desired'] = null;
                clear_commands($entry, time());
            } else {
                if (
                    strlen($set) !== strlen($entry['reported'])
                ) {
                    reject_transaction(
                        $db,
                        400,
                        'BAD_STATE_LENGTH'
                    );
                }

                if (!queue_commands($entry, $set)) {
                    reject_transaction(
                        $db,
                        409,
                        'RELAY_VERSION_EXHAUSTED'
                    );
                }

                $entry['desired'] =
                    $set === $entry['reported']
                        ? null
                        : $set;
            }

            save_runtime($db, $entry);
            $db->exec('COMMIT');
        } catch (Throwable $e) {
            try {
                $db->exec('ROLLBACK');
            } catch (Throwable $ignored) {
            }

            throw $e;
        }

        respond(200, 'OK;SET=' . $set . ';MAC=' . $mac);
    }

    if (isset($_GET['last'])) {
        $db = db();

        $query = $db->query(
            'SELECT record_json FROM packet_history
             ORDER BY id DESC LIMIT 1'
        );

        $record = $query->fetchColumn();

        if ($record !== false) {
            $decoded = json_decode($record, true);

            if (!is_array($decoded)) {
                throw new RuntimeException(
                    'Stored packet history is invalid'
                );
            }

            respond(
                200,
                json_encode(
                    $decoded,
                    JSON_PRETTY_PRINT
                    | JSON_UNESCAPED_UNICODE
                    | JSON_UNESCAPED_SLASHES
                ),
                'application/json'
            );
        }

        // تا پیش از رسیدن اولین بسته جدید، تاریخچه قدیمی هم خوانده می‌شود.
        if (is_file(OLD_HISTORY_FILE)) {
            $old = json_decode(
                (string) file_get_contents(OLD_HISTORY_FILE),
                true
            );

            if (is_array($old) && isset($old[0])) {
                respond(
                    200,
                    json_text($old[0]),
                    'application/json'
                );
            }
        }

        fail(404, 'NO_HISTORY');
    }

    respond(
        200,
        'OK;test.php;POST a Key-Value status packet here'
    );
}

try {
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

    if ($method === 'POST') {
        if (isset($_POST['COMMAND'])) {
            if ($_POST['COMMAND'] !== 'RELAY') {
                fail(400, 'UNKNOWN_COMMAND');
            }

            handle_relay_push($_POST);
        }

        if (empty($_POST)) {
            fail(400, 'NO_DATA');
        }

        handle_status_post($_POST);
    }

    handle_admin_get();
} catch (Throwable $e) {
    error_log(
        '[test.php] ' . get_class($e)
        . ': ' . $e->getMessage()
        . ' at ' . $e->getFile()
        . ':' . $e->getLine()
    );

    fail(500, 'STORAGE_OR_SERVER_ERROR');
}



// <?php
// /*
//  * test.php
//  *
//  * PHP 7.4+، افزونه PDO_SQLITE و PHP نسخه 64 بیتی لازم است.
//  * فایل را UTF-8 بدون BOM ذخیره کنید.
//  *
//  * دستگاه فقط در صورت داشتن MAC ثبت‌شده در device_secrets.php
//  * و HMAC معتبر، اجازه درج/ویرایش در دیتابیس را دارد.
//  */

// declare(strict_types=1);

// error_reporting(E_ALL);
// ini_set('display_errors', '0');
// ini_set('log_errors', '1');
// date_default_timezone_set('Asia/Tehran');

// define('BASE_DIR', __DIR__);

// /*
//  * بهتر است این مسیر خارج از پوشه قابل دسترسی وب باشد.
//  * در صورت نیاز، مسیر را متناسب با هاست خود تغییر دهید.
//  */
// define('DB_FILE', dirname(BASE_DIR) . '/devices_database.sqlite');

// define('OLD_STATE_FILE', BASE_DIR . '/devices_state.json');
// define('OLD_HISTORY_FILE', BASE_DIR . '/packets_history.json');
// define('MAX_HISTORY', 200);
// define('ALLOW_LEGACY_POST', true);

// /*
//  * پیش از استفاده از ?set و ?last یک کلید طولانی و محرمانه بگذارید.
//  * تا زمانی که خالی باشد، دسترسی مدیریتی غیرفعال است.
//  */
// define('ADMIN_KEY', '');

// ini_set('error_log', BASE_DIR . '/error_log');

// function respond(int $status, string $body, string $type = 'text/plain'): void
// {
//     while (ob_get_level() > 0) {
//         ob_end_clean();
//     }

//     http_response_code($status);
//     header('Content-Type: ' . $type . '; charset=UTF-8');
//     header('Cache-Control: no-store');
//     header('Content-Length: ' . strlen($body));
//     echo $body;
//     exit;
// }

// function fail(int $status, string $code, string $extra = ''): void
// {
//     respond(
//         $status,
//         'ERROR;CODE=' . $code . ($extra !== '' ? ';' . $extra : '')
//     );
// }

// function reject_transaction(
//     PDO $db,
//     int $status,
//     string $code,
//     string $extra = ''
// ): void {
//     $db->exec('ROLLBACK');
//     fail($status, $code, $extra);
// }

// function json_text($value): string
// {
//     $json = json_encode(
//         $value,
//         JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
//     );

//     if ($json === false) {
//         throw new RuntimeException('JSON encoding failed');
//     }

//     return $json;
// }

// function json_map(?string $value): array
// {
//     if ($value === null || $value === '') {
//         return array();
//     }

//     $data = json_decode($value, true);

//     if (json_last_error() !== JSON_ERROR_NONE || !is_array($data)) {
//         throw new RuntimeException('Invalid stored JSON');
//     }

//     return $data;
// }

// function decimal_compare(string $a, string $b): int
// {
//     $a = ltrim($a, '0');
//     $b = ltrim($b, '0');

//     if ($a === '') {
//         $a = '0';
//     }

//     if ($b === '') {
//         $b = '0';
//     }

//     if (strlen($a) !== strlen($b)) {
//         return strlen($a) < strlen($b) ? -1 : 1;
//     }

//     return strcmp($a, $b);
// }

// function valid_counter($counter): bool
// {
//     return is_string($counter)
//         && preg_match('/^[1-9][0-9]{0,19}$/D', $counter) === 1
//         && decimal_compare($counter, '18446744073709551615') <= 0;
// }

// function decode_channels(int $code): int
// {
//     $map = array(0 => 4, 1 => 8, 2 => 16);
//     return $map[$code] ?? 0;
// }

// function read_hex(array $post, string $name, int $bytes): string
// {
//     if (!isset($post[$name]) || !is_string($post[$name])) {
//         fail(400, 'MISSING_FIELD', 'FIELD=' . $name);
//     }

//     $value = $post[$name];

//     if (
//         strlen($value) !== $bytes * 2
//         || preg_match('/^[0-9a-fA-F]+$/D', $value) !== 1
//     ) {
//         fail(400, 'BAD_HEX_FIELD', 'FIELD=' . $name);
//     }

//     $decoded = hex2bin($value);

//     if ($decoded === false) {
//         fail(400, 'BAD_HEX_FIELD', 'FIELD=' . $name);
//     }

//     return $decoded;
// }

// function bitmap_array(string $raw, int $offset, int $count): array
// {
//     $result = array();

//     for ($i = 0; $i < $count; $i++) {
//         $result[] = (ord($raw[$offset + ($i >> 3)]) >> ($i & 7)) & 1;
//     }

//     return $result;
// }

// function u24le(string $raw, int $offset): int
// {
//     return ord($raw[$offset])
//         | (ord($raw[$offset + 1]) << 8)
//         | (ord($raw[$offset + 2]) << 16);
// }

// function u32le(string $raw, int $offset): int
// {
//     return ord($raw[$offset])
//         + ord($raw[$offset + 1]) * 256
//         + ord($raw[$offset + 2]) * 65536
//         + ord($raw[$offset + 3]) * 16777216;
// }

// function parse_packet(string $raw): array
// {
//     $length = strlen($raw);

//     if ($length < 15) {
//         fail(400, 'SHORT_PACKET', 'LENGTH=' . $length);
//     }

//     $mac = strtoupper(implode(
//         ':',
//         str_split(bin2hex(substr($raw, 0, 6)), 2)
//     ));

//     $ip = ord($raw[6]) . '.'
//         . ord($raw[7]) . '.'
//         . ord($raw[8]) . '.'
//         . ord($raw[9]);

//     $info = ord($raw[10]);
//     $info2 = ord($raw[11]);

//     $relayCap = ($info >> 4) & 3;
//     $touchCap = ($info >> 6) & 3;
//     $relayCount = decode_channels($relayCap);
//     $touchCount = decode_channels($touchCap);

//     if ($relayCount === 0 || $touchCount === 0) {
//         fail(400, 'UNSUPPORTED_CAPABILITY');
//     }

//     $relayBytes = ($relayCount + 7) >> 3;
//     $touchBytes = ($touchCount + 7) >> 3;

//     $relayOffset = 12;
//     $touchOffset = $relayOffset + $relayBytes;
//     $countOffset = $touchOffset + $touchBytes;
//     $headerLength = $countOffset + 1;

//     if ($length < $headerLength) {
//         fail(400, 'SHORT_PACKET', 'LENGTH=' . $length);
//     }

//     $timerCount = ord($raw[$countOffset]);

//     if ($timerCount > 32) {
//         fail(400, 'TOO_MANY_TIMERS');
//     }

//     $legacyLength = $headerLength + $timerCount * 12;
//     $newLength = $legacyLength + $relayCount * 4;

//     if ($length !== $legacyLength && $length !== $newLength) {
//         fail(400, 'BAD_LENGTH', 'RECEIVED=' . $length);
//     }

//     $hasAckver = ($length === $newLength);
//     $relays = bitmap_array($raw, $relayOffset, $relayCount);
//     $touches = bitmap_array($raw, $touchOffset, $touchCount);

//     $timers = array();

//     for ($i = 0; $i < $timerCount; $i++) {
//         $o = $headerLength + $i * 12;
//         $id = ord($raw[$o]);
//         $typeStatus = ord($raw[$o + 1]);
//         $weekMask = ord($raw[$o + 2]);

//         $timers[] = array(
//             'index'         => $i,
//             'relay_id'      => ($id >> 4) & 15,
//             'timer_id'      => $id & 15,
//             'type'          => $typeStatus & 15,
//             'status'        => ($typeStatus >> 4) & 15,
//             'daily'         => ($weekMask & 0x80) !== 0,
//             'week_mask'     => $weekMask & 0x7F,
//             'week_mask_raw' => $weekMask,
//             'start_hour'    => ord($raw[$o + 3]),
//             'start_minute'  => ord($raw[$o + 4]),
//             'time_on'       => u24le($raw, $o + 5),
//             'time_off'      => u24le($raw, $o + 8),
//             'count'         => ord($raw[$o + 11]),
//         );
//     }

//     $ackVersions = array();

//     if ($hasAckver) {
//         for ($i = 0; $i < $relayCount; $i++) {
//             $ackVersions[] = (string) u32le(
//                 $raw,
//                 $legacyLength + $i * 4
//             );
//         }
//     }

//     return array(
//         'mac'           => $mac,
//         'ip'            => $ip,
//         'device_info'   => $info,
//         'device_info_2' => $info2,
//         'device_type'   => $info & 15,
//         'relay_cap'     => $relayCap,
//         'touch_cap'     => $touchCap,
//         'relay_count'   => $relayCount,
//         'touch_count'   => $touchCount,
//         'relays'        => $relays,
//         'touches'       => $touches,
//         'timer_count'   => $timerCount,
//         'timers'        => $timers,
//         'has_ackver'    => $hasAckver,
//         'ack_versions'  => $ackVersions,
//     );
// }

// function device_columns(): array
// {
//     $columns = array(
//         'mac'                 => 'TEXT PRIMARY KEY',
//         'ip'                  => "TEXT NOT NULL DEFAULT ''",
//         'device_info'         => 'INTEGER NOT NULL DEFAULT 0',
//         'device_info_2'       => 'INTEGER NOT NULL DEFAULT 0',
//         'device_type'         => 'INTEGER NOT NULL DEFAULT 0',
//         'relay_cap'           => 'INTEGER NOT NULL DEFAULT 0',
//         'touch_cap'           => 'INTEGER NOT NULL DEFAULT 0',
//         'relay_count'         => 'INTEGER NOT NULL DEFAULT 0',
//         'touch_count'         => 'INTEGER NOT NULL DEFAULT 0',
//         'relay_string'        => "TEXT NOT NULL DEFAULT ''",
//         'touch_string'        => "TEXT NOT NULL DEFAULT ''",
//         'relays_json'         => "TEXT NOT NULL DEFAULT '[]'",
//         'touches_json'        => "TEXT NOT NULL DEFAULT '[]'",
//         'timer_count'         => 'INTEGER NOT NULL DEFAULT 0',
//         'timers_json'         => "TEXT NOT NULL DEFAULT '[]'",
//         'has_ackver'          => 'INTEGER NOT NULL DEFAULT 0',
//         'ack_versions_json'   => "TEXT NOT NULL DEFAULT '[]'",
//         'reset_occurred'      => 'INTEGER NOT NULL DEFAULT 0',
//         'poll_failure'        => 'INTEGER NOT NULL DEFAULT 0',
//         'wifi_disconnected'   => 'INTEGER NOT NULL DEFAULT 0',
//         'first_seen_date'     => "TEXT NOT NULL DEFAULT ''",
//         'first_seen_timestamp'=> 'INTEGER NOT NULL DEFAULT 0',
//         'last_seen_date'      => "TEXT NOT NULL DEFAULT ''",
//         'last_seen_timestamp' => 'INTEGER NOT NULL DEFAULT 0',
//         'change_count'        => 'INTEGER NOT NULL DEFAULT 0',
//     );

//     for ($i = 0; $i < 16; $i++) {
//         $columns['relay_' . $i] = 'INTEGER';
//     }

//     return $columns;
// }

// function db(): PDO
// {
//     static $connection = null;

//     if ($connection instanceof PDO) {
//         return $connection;
//     }

//     if (PHP_INT_SIZE < 8) {
//         throw new RuntimeException('64-bit PHP is required');
//     }

//     $connection = new PDO(
//         'sqlite:' . DB_FILE,
//         null,
//         null,
//         array(
//             PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
//             PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
//         )
//     );

//     $connection->exec('PRAGMA busy_timeout = 5000');
//     $connection->exec('PRAGMA journal_mode = WAL');

//     $definitions = device_columns();
//     $parts = array();

//     foreach ($definitions as $name => $definition) {
//         $parts[] = $name . ' ' . $definition;
//     }

//     $connection->exec(
//         'CREATE TABLE IF NOT EXISTS devices ('
//         . implode(', ', $parts)
//         . ')'
//     );

//     /*
//      * افزودن ستون‌های غایب در صورتی که devices_database.sqlite
//      * از نسخه قدیمی‌تری باقی مانده باشد؛ داده‌های قبلی حذف نمی‌شوند.
//      */
//     $existingColumns = array();

//     foreach ($connection->query('PRAGMA table_info(devices)') as $column) {
//         $existingColumns[$column['name']] = true;
//     }

//     if (!isset($existingColumns['mac'])) {
//         throw new RuntimeException('Existing devices table has no mac column');
//     }

//     foreach ($definitions as $name => $definition) {
//         if (!isset($existingColumns[$name])) {
//             $connection->exec(
//                 'ALTER TABLE devices ADD COLUMN '
//                 . $name . ' ' . $definition
//             );
//         }
//     }

//     // اگر جدول از قبل وجود داشته، باز هم یکتابودن MAC اعمال می‌شود.
//     $connection->exec(
//         'CREATE UNIQUE INDEX IF NOT EXISTS devices_mac_unique '
//         . 'ON devices(mac)'
//     );

//     $connection->exec(
//         'CREATE TABLE IF NOT EXISTS device_change_log (
//             id INTEGER PRIMARY KEY AUTOINCREMENT,
//             mac TEXT NOT NULL,
//             field_name TEXT NOT NULL,
//             old_value TEXT,
//             new_value TEXT,
//             changed_at TEXT NOT NULL,
//             changed_timestamp INTEGER NOT NULL
//         )'
//     );

//     $connection->exec(
//         'CREATE INDEX IF NOT EXISTS change_log_mac_id
//          ON device_change_log(mac, id)'
//     );

//     $connection->exec(
//         'CREATE TABLE IF NOT EXISTS packet_history (
//             id INTEGER PRIMARY KEY AUTOINCREMENT,
//             mac TEXT NOT NULL,
//             received_at TEXT NOT NULL,
//             received_timestamp INTEGER NOT NULL,
//             counter TEXT,
//             signature_hex TEXT NOT NULL,
//             raw_hex TEXT NOT NULL,
//             remote_ip TEXT NOT NULL,
//             remote_port TEXT NOT NULL,
//             user_agent TEXT NOT NULL,
//             packet_length INTEGER NOT NULL,
//             record_json TEXT NOT NULL
//         )'
//     );

//     $connection->exec(
//         'CREATE TABLE IF NOT EXISTS device_runtime (
//             mac TEXT PRIMARY KEY,
//             reported TEXT NOT NULL,
//             ip TEXT NOT NULL,
//             last_seen INTEGER NOT NULL,
//             desired TEXT,
//             last_counter TEXT,
//             relay_commands TEXT NOT NULL DEFAULT \'{}\',
//             relay_next_version TEXT NOT NULL DEFAULT \'{}\'
//         )'
//     );

//     $connection->exec(
//         'CREATE TABLE IF NOT EXISTS app_meta (
//             meta_key TEXT PRIMARY KEY,
//             meta_value TEXT NOT NULL
//         )'
//     );

//     import_old_state($connection);

//     return $connection;
// }

// function import_old_state(PDO $db): void
// {
//     $db->exec('BEGIN IMMEDIATE');

//     try {
//         $check = $db->prepare(
//             'SELECT meta_value FROM app_meta WHERE meta_key = ?'
//         );
//         $check->execute(array('state_json_imported'));
//         $alreadyImported = $check->fetchColumn();

//         if ($alreadyImported === false && is_file(OLD_STATE_FILE)) {
//             $raw = file_get_contents(OLD_STATE_FILE);

//             if ($raw === false) {
//                 throw new RuntimeException('Cannot read old state file');
//             }

//             $all = json_decode($raw, true);

//             if (
//                 json_last_error() !== JSON_ERROR_NONE
//                 || !is_array($all)
//             ) {
//                 throw new RuntimeException('Old state JSON is invalid');
//             }

//             $insert = $db->prepare(
//                 'INSERT OR IGNORE INTO device_runtime
//                  (mac, reported, ip, last_seen, desired,
//                   last_counter, relay_commands, relay_next_version)
//                  VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
//             );

//             foreach ($all as $mac => $entry) {
//                 if (
//                     !is_string($mac)
//                     || preg_match(
//                         '/^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$/D',
//                         $mac
//                     ) !== 1
//                     || !is_array($entry)
//                 ) {
//                     continue;
//                 }

//                 $reported = $entry['reported'] ?? '';

//                 if (
//                     !is_string($reported)
//                     || preg_match('/^[01]{1,16}$/D', $reported) !== 1
//                 ) {
//                     /*
//                      * وجود شمارنده بدون وضعیت معتبر را بی‌سروصدا
//                      * دور نمی‌اندازیم؛ این کار حفاظت replay را می‌شکند.
//                      */
//                     if (isset($entry['last_counter'])) {
//                         throw new RuntimeException(
//                             'Invalid old runtime for ' . $mac
//                         );
//                     }

//                     continue;
//                 }

//                 $lastCounter = $entry['last_counter'] ?? null;

//                 if (
//                     $lastCounter !== null
//                     && !valid_counter((string) $lastCounter)
//                 ) {
//                     throw new RuntimeException(
//                         'Invalid old counter for ' . $mac
//                     );
//                 }

//                 $insert->execute(array(
//                     strtoupper($mac),
//                     $reported,
//                     (string) ($entry['ip'] ?? ''),
//                     (int) ($entry['last_seen'] ?? 0),
//                     isset($entry['desired'])
//                         && is_string($entry['desired'])
//                         ? $entry['desired']
//                         : null,
//                     $lastCounter === null
//                         ? null
//                         : (string) $lastCounter,
//                     json_text(
//                         is_array($entry['relay_commands'] ?? null)
//                             ? $entry['relay_commands']
//                             : array()
//                     ),
//                     json_text(
//                         is_array($entry['relay_next_version'] ?? null)
//                             ? $entry['relay_next_version']
//                             : array()
//                     ),
//                 ));
//             }
//         }

//         if ($alreadyImported === false) {
//             $mark = $db->prepare(
//                 'INSERT INTO app_meta (meta_key, meta_value)
//                  VALUES (?, ?)'
//             );
//             $mark->execute(array('state_json_imported', '1'));
//         }

//         $db->exec('COMMIT');
//     } catch (Throwable $e) {
//         $db->exec('ROLLBACK');
//         throw $e;
//     }
// }

// function runtime(PDO $db, string $mac): ?array
// {
//     $query = $db->prepare(
//         'SELECT * FROM device_runtime WHERE mac = ?'
//     );
//     $query->execute(array($mac));

//     $row = $query->fetch();

//     if ($row === false) {
//         return null;
//     }

//     $row['relay_commands'] = json_map($row['relay_commands']);
//     $row['relay_next_version'] = json_map(
//         $row['relay_next_version']
//     );

//     return $row;
// }

// function save_runtime(PDO $db, array $entry): void
// {
//     $query = $db->prepare(
//         'INSERT INTO device_runtime
//          (mac, reported, ip, last_seen, desired,
//           last_counter, relay_commands, relay_next_version)
//          VALUES (?, ?, ?, ?, ?, ?, ?, ?)
//          ON CONFLICT(mac) DO UPDATE SET
//             reported = excluded.reported,
//             ip = excluded.ip,
//             last_seen = excluded.last_seen,
//             desired = excluded.desired,
//             last_counter = excluded.last_counter,
//             relay_commands = excluded.relay_commands,
//             relay_next_version = excluded.relay_next_version'
//     );

//     $query->execute(array(
//         $entry['mac'],
//         $entry['reported'],
//         $entry['ip'],
//         $entry['last_seen'],
//         $entry['desired'],
//         $entry['last_counter'],
//         json_text($entry['relay_commands']),
//         json_text($entry['relay_next_version']),
//     ));
// }

// function device_snapshot(array $p): array
// {
//     $info2 = $p['device_info_2'];

//     $snapshot = array(
//         'ip'                => $p['ip'],
//         'device_info'       => $p['device_info'],
//         'device_info_2'     => $info2,
//         'device_type'       => $p['device_type'],
//         'relay_cap'         => $p['relay_cap'],
//         'touch_cap'         => $p['touch_cap'],
//         'relay_count'       => $p['relay_count'],
//         'touch_count'       => $p['touch_count'],
//         'relay_string'      => implode('', $p['relays']),
//         'touch_string'      => implode('', $p['touches']),
//         'relays_json'       => json_text($p['relays']),
//         'touches_json'      => json_text($p['touches']),
//         'timer_count'       => $p['timer_count'],
//         'timers_json'       => json_text($p['timers']),
//         'has_ackver'        => $p['has_ackver'] ? 1 : 0,
//         'ack_versions_json' => json_text($p['ack_versions']),
//         'reset_occurred'    => ($info2 & 0x10) ? 1 : 0,
//         'poll_failure'      => ($info2 & 0x20) ? 1 : 0,
//         'wifi_disconnected' => ($info2 & 0x40) ? 1 : 0,
//     );

//     for ($i = 0; $i < 16; $i++) {
//         $snapshot['relay_' . $i] = $p['relays'][$i] ?? null;
//     }

//     return $snapshot;
// }

// function sync_device(
//     PDO $db,
//     array $p,
//     int $now,
//     string $date
// ): void {
//     $mac = $p['mac'];
//     $snapshot = device_snapshot($p);

//     $select = $db->prepare('SELECT * FROM devices WHERE mac = ?');
//     $select->execute(array($mac));
//     $old = $select->fetch();

//     if ($old === false) {
//         $values = array_merge(
//             array('mac' => $mac),
//             $snapshot,
//             array(
//                 'first_seen_date' => $date,
//                 'first_seen_timestamp' => $now,
//                 'last_seen_date' => $date,
//                 'last_seen_timestamp' => $now,
//                 'change_count' => 0,
//             )
//         );

//         $names = array_keys($values);
//         $placeholders = array_fill(0, count($names), '?');

//         $insert = $db->prepare(
//             'INSERT INTO devices ('
//             . implode(', ', $names)
//             . ') VALUES ('
//             . implode(', ', $placeholders)
//             . ')'
//         );

//         $insert->execute(array_values($values));
//         return;
//     }

//     $changes = array();

//     foreach ($snapshot as $field => $newValue) {
//         $oldValue = $old[$field] ?? null;

//         if (
//             $oldValue === null
//                 ? $newValue !== null
//                 : (
//                     $newValue === null
//                     || (string) $oldValue !== (string) $newValue
//                 )
//         ) {
//             $changes[$field] = array($oldValue, $newValue);
//         }
//     }

//     if (count($changes) === 0) {
//         /*
//          * شرط اصلی درخواست: در نبود تغییر، هیچ ستون دیگری
//          * از رکورد اصلی دستگاه به‌روزرسانی نمی‌شود.
//          */
//         $update = $db->prepare(
//             'UPDATE devices
//              SET last_seen_date = ?,
//                  last_seen_timestamp = ?
//              WHERE mac = ?'
//         );
//         $update->execute(array($date, $now, $mac));
//         return;
//     }

//     /*
//      * اگر تغییری باشد، کل snapshot جدید در رکورد اصلی جایگزین
//      * می‌شود؛ شمارنده تغییر، برای این بسته فقط یک بار زیاد می‌شود.
//      */
//     $sets = array();
//     $values = array();

//     foreach ($snapshot as $field => $value) {
//         $sets[] = $field . ' = ?';
//         $values[] = $value;
//     }

//     $sets[] = 'last_seen_date = ?';
//     $values[] = $date;

//     $sets[] = 'last_seen_timestamp = ?';
//     $values[] = $now;

//     $sets[] = 'change_count = change_count + 1';
//     $values[] = $mac;

//     $update = $db->prepare(
//         'UPDATE devices SET '
//         . implode(', ', $sets)
//         . ' WHERE mac = ?'
//     );
//     $update->execute($values);

//     $log = $db->prepare(
//         'INSERT INTO device_change_log
//          (mac, field_name, old_value, new_value,
//           changed_at, changed_timestamp)
//          VALUES (?, ?, ?, ?, ?, ?)'
//     );

//     foreach ($changes as $field => $pair) {
//         $log->execute(array(
//             $mac,
//             $field,
//             json_text($pair[0]),
//             json_text($pair[1]),
//             $date,
//             $now,
//         ));
//     }
// }

// function save_packet_history(
//     PDO $db,
//     array $record,
//     string $signatureHex
// ): void {
//     $insert = $db->prepare(
//         'INSERT INTO packet_history
//          (mac, received_at, received_timestamp, counter,
//           signature_hex, raw_hex, remote_ip, remote_port,
//           user_agent, packet_length, record_json)
//          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
//     );

//     $insert->execute(array(
//         $record['mac'],
//         $record['received_at'],
//         $record['timestamp'],
//         $record['counter'],
//         $signatureHex,
//         $record['raw_hex'],
//         $record['remote_addr'],
//         $record['remote_port'],
//         $record['user_agent'],
//         $record['packet_length'],
//         json_text($record),
//     ));

//     // مانند فایل قدیمی، فقط ۲۰۰ بسته آخر نگه داشته می‌شوند.
//     $delete = $db->prepare(
//         'DELETE FROM packet_history
//          WHERE id NOT IN (
//              SELECT id FROM packet_history
//              ORDER BY id DESC LIMIT ?
//          )'
//     );
//     $delete->bindValue(1, MAX_HISTORY, PDO::PARAM_INT);
//     $delete->execute();
// }

// function device_secret(string $mac): string
// {
//     $file = BASE_DIR . '/device_secrets.php';

//     if (!is_file($file)) {
//         throw new RuntimeException('device_secrets.php is missing');
//     }

//     $secrets = require $file;

//     if (!is_array($secrets) || !isset($secrets[$mac])) {
//         fail(401, 'UNKNOWN_DEVICE');
//     }

//     $hex = $secrets[$mac];

//     if (
//         !is_string($hex)
//         || preg_match('/^[0-9a-fA-F]{64}$/D', $hex) !== 1
//     ) {
//         fail(500, 'INVALID_DEVICE_SECRET');
//     }

//     return hex2bin($hex);
// }

// function queue_commands(array &$entry, string $desired): bool
// {
//     $reported = $entry['reported'];

//     if (
//         strlen($reported) !== strlen($desired)
//         || preg_match('/^[01]{1,16}$/D', $reported) !== 1
//     ) {
//         return false;
//     }

//     $next = $entry['relay_next_version'];
//     $commands = $entry['relay_commands'];
//     $now = time();

//     for ($ch = 0; $ch < strlen($desired); $ch++) {
//         if ($desired[$ch] === $reported[$ch]) {
//             continue;
//         }

//         $last = (string) ($next[$ch] ?? '0');

//         if (
//             preg_match('/^(0|[1-9][0-9]{0,9})$/D', $last) !== 1
//             || decimal_compare($last, '4294967295') >= 0
//         ) {
//             return false;
//         }

//         $version = (string) ((int) $last + 1);
//         $next[$ch] = $version;

//         $commands[$ch] = array(
//             'version' => $version,
//             'state' => (int) $desired[$ch],
//             'pending' => true,
//             'created_at' => $now,
//         );
//     }

//     // فقط وقتی همه کانال‌ها معتبر بودند، تغییرات اعمال می‌شود.
//     $entry['relay_next_version'] = $next;
//     $entry['relay_commands'] = $commands;
//     return true;
// }

// function clear_commands(array &$entry, int $now): void
// {
//     foreach ($entry['relay_commands'] as $ch => $command) {
//         if (is_array($command) && !empty($command['pending'])) {
//             $entry['relay_commands'][$ch]['pending'] = false;
//             $entry['relay_commands'][$ch]['cleared_at'] = $now;
//         }
//     }
// }

// function handle_relay_push(array $post): void
// {
//     if (
//         !isset($post['MAC'])
//         || !is_string($post['MAC'])
//         || preg_match('/^[0-9a-fA-F]{12}$/D', $post['MAC']) !== 1
//     ) {
//         fail(400, 'BAD_MAC');
//     }

//     if (
//         !isset($post['CHANNEL'])
//         || !is_string($post['CHANNEL'])
//         || preg_match('/^(0|[1-9][0-9]?)$/D', $post['CHANNEL']) !== 1
//     ) {
//         fail(400, 'BAD_CHANNEL');
//     }

//     if (
//         !isset($post['STATE'])
//         || !is_string($post['STATE'])
//         || preg_match('/^[01]$/D', $post['STATE']) !== 1
//     ) {
//         fail(400, 'BAD_STATE');
//     }

//     if (!valid_counter($post['COUNTER'] ?? null)) {
//         fail(400, 'BAD_COUNTER');
//     }

//     if (
//         !isset($post['SIGNATURE'])
//         || !is_string($post['SIGNATURE'])
//         || preg_match('/^[0-9a-fA-F]{64}$/D', $post['SIGNATURE']) !== 1
//     ) {
//         fail(400, 'BAD_SIGNATURE');
//     }

//     $macHex = strtoupper($post['MAC']);
//     $macRaw = hex2bin($macHex);
//     $mac = implode(':', str_split($macHex, 2));

//     $channel = (int) $post['CHANNEL'];
//     $state = (int) $post['STATE'];
//     $counter = $post['COUNTER'];
//     $signature = hex2bin($post['SIGNATURE']);
//     $secret = device_secret($mac);

//     $payload = $macRaw . chr($channel) . chr($state);
//     $signed = "DEVICE_TO_SERVER\0"
//         . $counter . "\0"
//         . $payload;

//     $expected = hash_hmac('sha256', $signed, $secret, true);

//     if (!hash_equals($expected, $signature)) {
//         fail(401, 'INVALID_HMAC');
//     }

//     $db = db();
//     $db->exec('BEGIN IMMEDIATE');

//     try {
//         $entry = runtime($db, $mac);

//         if ($entry === null) {
//             reject_transaction($db, 409, 'NO_DEVICE_STATE');
//         }

//         $previous = $entry['last_counter'];

//         if (
//             $previous !== null
//             && (
//                 !valid_counter((string) $previous)
//                 || decimal_compare($counter, (string) $previous) <= 0
//             )
//         ) {
//             reject_transaction(
//                 $db,
//                 409,
//                 'REPLAY_OR_STALE_COUNTER',
//                 'LAST_COUNTER=' . $previous
//             );
//         }

//         $reported = $entry['reported'];

//         if (
//             preg_match('/^[01]{1,16}$/D', $reported) !== 1
//             || $channel >= strlen($reported)
//         ) {
//             reject_transaction($db, 400, 'BAD_CHANNEL');
//         }

//         $reported[$channel] = (string) $state;
//         $entry['reported'] = $reported;

//         $desired = $entry['desired'];

//         if (
//             is_string($desired)
//             && strlen($desired) === strlen($reported)
//             && preg_match('/^[01]+$/D', $desired) === 1
//         ) {
//             $desired[$channel] = (string) $state;
//             $entry['desired'] =
//                 $desired === $reported ? null : $desired;
//         } else {
//             $entry['desired'] = null;
//         }

//         // تغییر محلی دستگاه، فرمان معوق همان کانال را خنثی می‌کند.
//         if (isset($entry['relay_commands'][$channel])) {
//             $entry['relay_commands'][$channel]['pending'] = false;
//             $entry['relay_commands'][$channel]['cleared_at'] = time();
//         }

//         $entry['last_seen'] = time();
//         $entry['last_counter'] = $counter;

//         save_runtime($db, $entry);
//         $db->exec('COMMIT');
//     } catch (Throwable $e) {
//         try {
//             $db->exec('ROLLBACK');
//         } catch (Throwable $ignored) {
//         }

//         throw $e;
//     }

//     $responseSigned = "SERVER_TO_DEVICE\0"
//         . $counter . "\0"
//         . $reported;

//     $responseSignature = strtoupper(bin2hex(hash_hmac(
//         'sha256',
//         $responseSigned,
//         $secret,
//         true
//     )));

//     respond(
//         200,
//         'COUNTER=' . $counter
//         . '&RELAY=' . $reported
//         . '&SIGNATURE=' . $responseSignature
//     );
// }

// function handle_status_post(array $post): void
// {
//     $macRaw = read_hex($post, 'MAC', 6);
//     $ipRaw = read_hex($post, 'IP', 4);
//     $deviceRaw = read_hex($post, 'DEVICE', 1);
//     $deviceInfo2Raw = read_hex($post, 'DEVICE_INFO_2', 1);

//     $deviceInfo = ord($deviceRaw[0]);
//     $relayCount = decode_channels(($deviceInfo >> 4) & 3);
//     $touchCount = decode_channels(($deviceInfo >> 6) & 3);

//     if ($relayCount === 0 || $touchCount === 0) {
//         fail(400, 'UNSUPPORTED_CAPABILITY');
//     }

//     $relayRaw = read_hex(
//         $post,
//         'RELAY',
//         ($relayCount + 7) >> 3
//     );

//     $touchRaw = read_hex(
//         $post,
//         'TOUCH',
//         ($touchCount + 7) >> 3
//     );

//     if (
//         !isset($post['TIMER_COUNT'])
//         || !is_string($post['TIMER_COUNT'])
//         || preg_match(
//             '/^(0|[1-9][0-9]{0,2})$/D',
//             $post['TIMER_COUNT']
//         ) !== 1
//     ) {
//         fail(400, 'BAD_TIMER_COUNT');
//     }

//     $timerCount = (int) $post['TIMER_COUNT'];

//     if ($timerCount > 32) {
//         fail(400, 'TOO_MANY_TIMERS');
//     }

//     $timersRaw = '';

//     for ($i = 0; $i < $timerCount; $i++) {
//         $timersRaw .= read_hex($post, 'TIMER' . $i, 12);
//     }

//     $hasAckver = array_key_exists('ACKVER', $post);
//     $ackRaw = $hasAckver
//         ? read_hex($post, 'ACKVER', $relayCount * 4)
//         : '';

//     $signature = read_hex($post, 'SIGNATURE', 32);
//     $useCounter = array_key_exists('COUNTER', $post);
//     $counter = $useCounter ? $post['COUNTER'] : null;

//     if ($useCounter && !valid_counter($counter)) {
//         fail(400, 'BAD_COUNTER');
//     }

//     if (!$useCounter && !ALLOW_LEGACY_POST) {
//         fail(400, 'COUNTER_REQUIRED');
//     }

//     if ($hasAckver && !$useCounter) {
//         fail(400, 'COUNTER_REQUIRED');
//     }

//     $payload = $macRaw
//         . $ipRaw
//         . $deviceRaw
//         . $deviceInfo2Raw
//         . $relayRaw
//         . $touchRaw
//         . chr($timerCount)
//         . $timersRaw
//         . $ackRaw;

//     $rawSigned = $payload . $signature;

//     $mac = strtoupper(implode(
//         ':',
//         str_split(bin2hex($macRaw), 2)
//     ));

//     $secret = device_secret($mac);

//     $signed = $useCounter
//         ? "DEVICE_TO_SERVER\0" . $counter . "\0" . $payload
//         : $payload;

//     $expected = hash_hmac('sha256', $signed, $secret, true);

//     if (!hash_equals($expected, $signature)) {
//         fail(401, 'INVALID_HMAC');
//     }

//     $p = parse_packet($payload);
//     $now = time();
//     $date = date('Y-m-d H:i:s', $now);
//     $reported = implode('', $p['relays']);

//     $record = array_merge(
//         array(
//             'received_at' => $date,
//             'timestamp' => $now,
//             'remote_addr' =>
//                 (string) ($_SERVER['REMOTE_ADDR'] ?? ''),
//             'remote_port' =>
//                 (string) ($_SERVER['REMOTE_PORT'] ?? ''),
//             'user_agent' =>
//                 (string) ($_SERVER['HTTP_USER_AGENT'] ?? ''),
//             'packet_length' => strlen($rawSigned),
//             'raw_hex' => strtoupper(bin2hex($rawSigned)),
//             'signature_hex' =>
//                 strtoupper(bin2hex($signature)),
//             'counter' => $counter,
//             'relay_string' => $reported,
//         ),
//         $p
//     );

//     $db = db();
//     $db->exec('BEGIN IMMEDIATE');

//     try {
//         $entry = runtime($db, $p['mac']);

//         if ($entry === null) {
//             $entry = array(
//                 'mac' => $p['mac'],
//                 'reported' => $reported,
//                 'ip' => $p['ip'],
//                 'last_seen' => 0,
//                 'desired' => null,
//                 'last_counter' => null,
//                 'relay_commands' => array(),
//                 'relay_next_version' => array(),
//             );
//         }

//         $previous = $entry['last_counter'];

//         if (
//             $useCounter
//             && $previous !== null
//             && (
//                 !valid_counter((string) $previous)
//                 || decimal_compare(
//                     $counter,
//                     (string) $previous
//                 ) <= 0
//             )
//         ) {
//             reject_transaction(
//                 $db,
//                 409,
//                 'REPLAY_OR_STALE_COUNTER',
//                 'LAST_COUNTER=' . $previous
//             );
//         }

//         $stale = (int) $entry['last_seen'] <= 0
//             || $now - (int) $entry['last_seen'] > 20;

//         $recovery = ($p['device_info_2'] & 0x70) !== 0;

//         if ($stale || $recovery) {
//             $entry['desired'] = null;
//             clear_commands($entry, $now);
//         }

//         $response = $reported;
//         $commandVersions = array_fill(
//             0,
//             $p['relay_count'],
//             '0'
//         );

//         if ($p['has_ackver']) {
//             // ACK فقط فرمانی را می‌بندد که نسخه‌اش دقیقاً برابر باشد.
//             foreach ($p['ack_versions'] as $ch => $ackVersion) {
//                 if (
//                     $ackVersion === '0'
//                     || !isset($entry['relay_commands'][$ch])
//                 ) {
//                     continue;
//                 }

//                 $command = $entry['relay_commands'][$ch];

//                 if (
//                     !empty($command['pending'])
//                     && isset($command['version'])
//                     && (string) $command['version'] === $ackVersion
//                 ) {
//                     $entry['relay_commands'][$ch]['pending'] = false;
//                     $entry['relay_commands'][$ch]['acked_at'] = $now;
//                 }
//             }

//             $desiredFromCommands = $reported;

//             for ($ch = 0; $ch < $p['relay_count']; $ch++) {
//                 $command = $entry['relay_commands'][$ch] ?? null;

//                 if (
//                     !is_array($command)
//                     || empty($command['pending'])
//                     || !isset($command['version'], $command['state'])
//                 ) {
//                     continue;
//                 }

//                 $version = (string) $command['version'];
//                 $state = (string) $command['state'];

//                 if (
//                     preg_match(
//                         '/^[1-9][0-9]{0,9}$/D',
//                         $version
//                     ) !== 1
//                     || decimal_compare(
//                         $version,
//                         '4294967295'
//                     ) > 0
//                     || preg_match('/^[01]$/D', $state) !== 1
//                 ) {
//                     continue;
//                 }

//                 $response[$ch] = $state;
//                 $desiredFromCommands[$ch] = $state;
//                 $commandVersions[$ch] = $version;
//             }

//             $entry['desired'] =
//                 $desiredFromCommands === $reported
//                     ? null
//                     : $desiredFromCommands;
//         } else {
//             // Firmware فاقد ACKVER همچنان از desired استفاده می‌کند.
//             $desired = $entry['desired'];

//             if (
//                 is_string($desired)
//                 && strlen($desired) === strlen($reported)
//                 && preg_match('/^[01]+$/D', $desired) === 1
//             ) {
//                 if ($desired === $reported) {
//                     $entry['desired'] = null;
//                     clear_commands($entry, $now);
//                 } else {
//                     $response = $desired;
//                 }
//             } else {
//                 $entry['desired'] = null;
//             }
//         }

//         $entry['reported'] = $reported;
//         $entry['ip'] = $p['ip'];
//         $entry['last_seen'] = $now;

//         if ($useCounter) {
//             $entry['last_counter'] = $counter;
//         }

//         /*
//          * درج یا مقایسه رکورد بر اساس MAC، ثبت لاگ تغییرات،
//          * ثبت تاریخچه و پذیرش Counter همگی در همین تراکنش‌اند.
//          */
//         sync_device($db, $p, $now, $date);
//         save_runtime($db, $entry);
//         save_packet_history(
//             $db,
//             $record,
//             $record['signature_hex']
//         );

//         $db->exec('COMMIT');
//     } catch (Throwable $e) {
//         try {
//             $db->exec('ROLLBACK');
//         } catch (Throwable $ignored) {
//         }

//         throw $e;
//     }

//     header('X-Packet-Length: ' . strlen($rawSigned));
//     header('X-Timer-Count: ' . $p['timer_count']);

//     if (!$useCounter) {
//         respond(200, $response);
//     }

//     if ($p['has_ackver']) {
//         $cmdverText = implode(',', $commandVersions);

//         $responseSigned = "SERVER_TO_DEVICE\0"
//             . $counter . "\0"
//             . $response . "\0"
//             . $cmdverText;

//         $responseSignature = strtoupper(bin2hex(hash_hmac(
//             'sha256',
//             $responseSigned,
//             $secret,
//             true
//         )));

//         respond(
//             200,
//             'COUNTER=' . $counter
//             . '&RELAY=' . $response
//             . '&CMDVER=' . $cmdverText
//             . '&SIGNATURE=' . $responseSignature
//         );
//     }

//     $responseSigned = "SERVER_TO_DEVICE\0"
//         . $counter . "\0"
//         . $response;

//     $responseSignature = strtoupper(bin2hex(hash_hmac(
//         'sha256',
//         $responseSigned,
//         $secret,
//         true
//     )));

//     respond(
//         200,
//         'COUNTER=' . $counter
//         . '&RELAY=' . $response
//         . '&SIGNATURE=' . $responseSignature
//     );
// }

// function handle_admin_get(): void
// {
//     $adminRequest = isset($_GET['set']) || isset($_GET['last']);

//     if ($adminRequest) {
//         $provided = $_GET['key'] ?? null;

//         if (
//             ADMIN_KEY === ''
//             || !is_string($provided)
//             || !hash_equals(ADMIN_KEY, $provided)
//         ) {
//             fail(403, 'FORBIDDEN');
//         }
//     }

//     if (isset($_GET['set'])) {
//         $mac = isset($_GET['mac']) && is_string($_GET['mac'])
//             ? strtoupper(trim($_GET['mac']))
//             : '';

//         $set = is_string($_GET['set'])
//             ? trim($_GET['set'])
//             : '';

//         if (
//             preg_match(
//                 '/^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/D',
//                 $mac
//             ) !== 1
//         ) {
//             fail(400, 'BAD_MAC');
//         }

//         if (
//             $set !== 'clear'
//             && preg_match('/^[01]{1,16}$/D', $set) !== 1
//         ) {
//             fail(400, 'BAD_STATE');
//         }

//         $db = db();
//         $db->exec('BEGIN IMMEDIATE');

//         try {
//             $entry = runtime($db, $mac);
//             $lastSeen = $entry === null
//                 ? 0
//                 : (int) $entry['last_seen'];

//             $age = $lastSeen > 0
//                 ? max(0, time() - $lastSeen)
//                 : -1;

//             if ($age < 0 || $age > 20) {
//                 reject_transaction(
//                     $db,
//                     409,
//                     'DEVICE_STALE',
//                     'AGE=' . $age
//                 );
//             }

//             if ($set === 'clear') {
//                 $entry['desired'] = null;
//                 clear_commands($entry, time());
//             } else {
//                 if (
//                     strlen($set) !== strlen($entry['reported'])
//                 ) {
//                     reject_transaction(
//                         $db,
//                         400,
//                         'BAD_STATE_LENGTH'
//                     );
//                 }

//                 if (!queue_commands($entry, $set)) {
//                     reject_transaction(
//                         $db,
//                         409,
//                         'RELAY_VERSION_EXHAUSTED'
//                     );
//                 }

//                 $entry['desired'] =
//                     $set === $entry['reported']
//                         ? null
//                         : $set;
//             }

//             save_runtime($db, $entry);
//             $db->exec('COMMIT');
//         } catch (Throwable $e) {
//             try {
//                 $db->exec('ROLLBACK');
//             } catch (Throwable $ignored) {
//             }

//             throw $e;
//         }

//         respond(200, 'OK;SET=' . $set . ';MAC=' . $mac);
//     }

//     if (isset($_GET['last'])) {
//         $db = db();

//         $query = $db->query(
//             'SELECT record_json FROM packet_history
//              ORDER BY id DESC LIMIT 1'
//         );

//         $record = $query->fetchColumn();

//         if ($record !== false) {
//             $decoded = json_decode($record, true);

//             if (!is_array($decoded)) {
//                 throw new RuntimeException(
//                     'Stored packet history is invalid'
//                 );
//             }

//             respond(
//                 200,
//                 json_encode(
//                     $decoded,
//                     JSON_PRETTY_PRINT
//                     | JSON_UNESCAPED_UNICODE
//                     | JSON_UNESCAPED_SLASHES
//                 ),
//                 'application/json'
//             );
//         }

//         // تا پیش از رسیدن اولین بسته جدید، تاریخچه قدیمی هم خوانده می‌شود.
//         if (is_file(OLD_HISTORY_FILE)) {
//             $old = json_decode(
//                 (string) file_get_contents(OLD_HISTORY_FILE),
//                 true
//             );

//             if (is_array($old) && isset($old[0])) {
//                 respond(
//                     200,
//                     json_text($old[0]),
//                     'application/json'
//                 );
//             }
//         }

//         fail(404, 'NO_HISTORY');
//     }

//     respond(
//         200,
//         'OK;test.php;POST a Key-Value status packet here'
//     );
// }

// try {
//     $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

//     if ($method === 'POST') {
//         if (isset($_POST['COMMAND'])) {
//             if ($_POST['COMMAND'] !== 'RELAY') {
//                 fail(400, 'UNKNOWN_COMMAND');
//             }

//             handle_relay_push($_POST);
//         }

//         if (empty($_POST)) {
//             fail(400, 'NO_DATA');
//         }

//         handle_status_post($_POST);
//     }

//     handle_admin_get();
// } catch (Throwable $e) {
//     error_log(
//         '[test.php] ' . get_class($e)
//         . ': ' . $e->getMessage()
//         . ' at ' . $e->getFile()
//         . ':' . $e->getLine()
//     );

//     fail(500, 'STORAGE_OR_SERVER_ERROR');
// }
