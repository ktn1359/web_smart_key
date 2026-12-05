<?php

require_once __DIR__ . '/config.php';
require_once __DIR__ . '/admin_auth.php';
require_once __DIR__ . '/json_storage.php';

admin_require_login();

header('Cache-Control: no-store, no-cache, must-revalidate');
header('Pragma: no-cache');
header('X-Content-Type-Options: nosniff');
header('Content-Type: text/html; charset=UTF-8');

function migration_h($value)
{
    return htmlspecialchars(
        (string)$value,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
}

function migration_canonicalize($value)
{
    if (!is_array($value)) {
        return $value;
    }

    foreach ($value as $key => $item) {
        $value[$key] = migration_canonicalize($item);
    }

    if (!array_is_list($value)) {
        ksort($value);
    }

    return $value;
}

function migration_signature($value)
{
    return json_encode(
        migration_canonicalize($value),
        JSON_UNESCAPED_UNICODE |
        JSON_UNESCAPED_SLASHES |
        JSON_PRESERVE_ZERO_FRACTION |
        JSON_THROW_ON_ERROR
    );
}

function migration_decode_snapshot_json($raw, $name)
{
    if (!is_string($raw) || trim($raw) === '') {
        throw new RuntimeException(
            'SNAPSHOT_FILE_EMPTY: ' . $name
        );
    }

    $data = json_decode(
        $raw,
        true,
        512,
        JSON_THROW_ON_ERROR
    );

    if (!is_array($data)) {
        throw new RuntimeException(
            'INVALID_JSON_ROOT: ' . $name
        );
    }

    return array(
        'data' => $data,
        'size' => strlen($raw),
        'sha256' => hash('sha256', $raw)
    );
}

function migration_capture_snapshot(
    $statePath,
    $historyPath,
    $gateHeld = false
) {
    $gate = null;

    if (!$gateHeld) {
        $gate = storage_gate_acquire();
    }

    try {

        foreach (
            array($statePath, $historyPath) as $path
        ) {
            if (!is_file($path) || !is_readable($path)) {
                throw new RuntimeException(
                    'FILE_MISSING_OR_UNREADABLE: ' .
                    basename($path)
                );
            }
        }

        $stateRaw = file_get_contents($statePath);

        if ($stateRaw === false) {
            throw new RuntimeException(
                'SNAPSHOT_READ_FAILED: devices_state.json'
            );
        }

        $historyRaw = file_get_contents($historyPath);

        if ($historyRaw === false) {
            throw new RuntimeException(
                'SNAPSHOT_READ_FAILED: packets_history.json'
            );
        }

        return array(
            'state_raw' => $stateRaw,
            'history_raw' => $historyRaw,
            'captured_at' => time()
        );

    } finally {

        if (!$gateHeld) {
            storage_gate_release($gate);
        }
    }
}

function migration_valid_mac($mac)
{
    return is_string($mac) &&
        preg_match(
            '/^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/i',
            $mac
        );
}

function migration_packet_time($packet)
{
    if (isset($packet['timestamp']) &&
        is_numeric($packet['timestamp'])) {
        return (int)$packet['timestamp'];
    }

    if (isset($packet['received_at']) &&
        is_numeric($packet['received_at'])) {
        return (int)$packet['received_at'];
    }

    return 0;
}

function migration_json($value)
{
    return json_encode(
        $value,
        JSON_UNESCAPED_UNICODE |
        JSON_UNESCAPED_SLASHES |
        JSON_PRESERVE_ZERO_FRACTION |
        JSON_THROW_ON_ERROR
    );
}

function migration_compare_decimal($a, $b)
{
    $a = (string)$a;
    $b = (string)$b;

    if (!ctype_digit($a) || !ctype_digit($b)) {
        return null;
    }

    $a = ltrim($a, '0');
    $b = ltrim($b, '0');

    if ($a === '') $a = '0';
    if ($b === '') $b = '0';

    if (strlen($a) < strlen($b)) return -1;
    if (strlen($a) > strlen($b)) return 1;

    return strcmp($a, $b);
}

function migration_semantic_value($packet, $field)
{
    if ($field === 'relays') {
        if (isset($packet['relays']) && is_array($packet['relays'])) {
            return array_values($packet['relays']);
        }

        if (
            isset($packet['relay_string']) &&
            is_string($packet['relay_string']) &&
            preg_match('/^[01]+$/', $packet['relay_string'])
        ) {
            return array_map(
                'intval',
                str_split($packet['relay_string'])
            );
        }

        return null;
    }

    return array_key_exists($field, $packet)
        ? $packet[$field]
        : null;
}

function migration_readonly_schema()
{
    if (!is_file(DB_FILE) || !is_readable(DB_FILE)) {
        throw new RuntimeException('DATABASE_FILE_NOT_READABLE');
    }

    if (!extension_loaded('pdo_sqlite')) {
        throw new RuntimeException('PDO_SQLITE_MISSING');
    }

    $pdo = new PDO(
        'sqlite:file:' . DB_FILE . '?mode=ro',
        null,
        null,
        array(
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC
        )
    );

    $required = array(
        'devices' => array(
            'mac',
            'project_name',
            'ip',
            'device_info',
            'device_info_2',
            'device_type',
            'relay_cap',
            'touch_cap',
            'relay_count',
            'touch_count',
            'relays_json',
            'touches_json',
            'relay_raw_hex',
            'touch_raw_hex',
            'timer_count',
            'has_ackver',
            'timers_json',
            'ack_versions_json',
            'reported',
            'desired',
            'last_counter',
            'last_seen',
            'relay_next_version_json',
            'relay_commands_json',
            'last_packet_json',
            'packet_length',
            'raw_hex',
            'remote_addr',
            'extra_data_json',
            'created_at',
            'updated_at'
        ),
        'device_history' => array(
            'id',
            'mac',
            'event_time',
            'event_type',
            'source',
            'changed_fields_json',
            'old_values_json',
            'new_values_json',
            'old_ip',
            'new_ip',
            'packet_json',
            'remote_addr'
        )
    );

    $schema = array();

    foreach ($required as $table => $columns) {
        $stmt = $pdo->query(
            'PRAGMA table_info("' . $table . '")'
        );

        $actual = array();

        foreach ($stmt->fetchAll() as $column) {
            $actual[] = $column['name'];
        }
if (!$actual) {
            throw new RuntimeException(
                'DATABASE_TABLE_MISSING: ' . $table
            );
        }

        $missing = array_diff($columns, $actual);

        if ($missing) {
            throw new RuntimeException(
                'DATABASE_COLUMNS_MISSING: ' .
                $table . ':' . implode(',', $missing)
            );
        }

        $schema[$table] = $actual;
    }

    $version = (int)$pdo
        ->query('PRAGMA user_version')
        ->fetchColumn();

    if ($version !== DB_SCHEMA_VERSION) {
        throw new RuntimeException(
            'DATABASE_SCHEMA_VERSION_MISMATCH: ' . $version
        );
    }
	
		$deviceCount = (int)$pdo
			->query('SELECT COUNT(*) FROM devices')
			->fetchColumn();

		$historyCount = (int)$pdo
			->query('SELECT COUNT(*) FROM device_history')
			->fetchColumn();

		$applicationId = (int)$pdo
			->query('PRAGMA application_id')
			->fetchColumn();
			
			
			return array(
				'version' => $version,
				'tables' => $schema,
				'device_count' => $deviceCount,
				'history_count' => $historyCount,
				'application_id' => $applicationId
			);
}

function migration_run_preflight(
    $includePlan = false,
    $gateHeld = false
)
{
    $statePath = DIR . '/devices_state.json';
    $historyPath = DIR . '/packets_history.json';

		$snapshot = migration_capture_snapshot(
			$statePath,
			$historyPath,
			$gateHeld
		);

    $stateFile = migration_decode_snapshot_json(
        $snapshot['state_raw'],
        'devices_state.json'
    );

    $historyFile = migration_decode_snapshot_json(
        $snapshot['history_raw'],
        'packets_history.json'
    );

    $devices = $stateFile['data'];
    $history = $historyFile['data'];

    $report = array();

    $report[] = 'PREFLIGHT_STATUS=STARTED';
    $report[] = 'SNAPSHOT_STATUS=OK';
    $report[] = 'SNAPSHOT_LOCK=storage_gate';
    $report[] = 'SNAPSHOT_CAPTURED_AT=' . $snapshot['captured_at'];

    $report[] = 'STATE_FILE=OK';
    $report[] = 'STATE_FILE_SIZE=' . $stateFile['size'];
    $report[] = 'STATE_SHA256=' . $stateFile['sha256'];

    $report[] = 'HISTORY_FILE=OK';
    $report[] = 'HISTORY_FILE_SIZE=' . $historyFile['size'];
    $report[] = 'HISTORY_SHA256=' . $historyFile['sha256'];

    $errors = array();
    $normalizedDevices = array();
    $latestPackets = array();
    $packetsByMac = array();

    // ---------------------------------
    // 1. بررسی دستگاه‌ها
    // ---------------------------------

    $invalidDevices = 0;

    foreach ($devices as $mac => $entry) {

        if (
            !migration_valid_mac($mac) ||
            !is_array($entry)
        ) {
            $invalidDevices++;
            $errors[] = 'INVALID_DEVICE_ENTRY';
            continue;
        }

        $mac = strtoupper($mac);

        if (isset($normalizedDevices[$mac])) {
            $invalidDevices++;
            $errors[] = 'DUPLICATE_NORMALIZED_MAC:' . $mac;
            continue;
        }

        $normalizedDevices[$mac] = $entry;
    }

    $report[] = 'DEVICE_COUNT=' . count($normalizedDevices);
    $report[] = 'INVALID_DEVICE_ENTRIES=' . $invalidDevices;

    // ---------------------------------
    // 2. بررسی بسته‌های تاریخچه
    // ---------------------------------

    $invalidPackets = 0;
    $validPackets = 0;

    foreach ($history as $packet) {

        if (!is_array($packet)) {
            $invalidPackets++;
            continue;
        }

        $mac = isset($packet['mac'])
            ? strtoupper((string)$packet['mac'])
            : '';

        $time = migration_packet_time($packet);

        if (!migration_valid_mac($mac) || $time <= 0) {
            $invalidPackets++;
            continue;
        }

        if (
            isset($packet['counter']) &&
            !ctype_digit((string)$packet['counter'])
        ) {
            $invalidPackets++;
            continue;
        }

        $packetsByMac[$mac][] = $packet;
        $validPackets++;
    }

    $report[] = 'HISTORY_PACKET_COUNT=' . count($history);
    $report[] = 'VALID_PACKET_COUNT=' . $validPackets;
    $report[] = 'INVALID_PACKET_ENTRIES=' . $invalidPackets;
// ---------------------------------
    // 3. مرتب‌سازی و تعیین آخرین بسته
    // ---------------------------------

    foreach ($packetsByMac as $mac => &$packets) {

        usort($packets, function ($a, $b) {

            $timeCompare =
                migration_packet_time($a) <=>
                migration_packet_time($b);

            if ($timeCompare !== 0) {
                return $timeCompare;
            }

				$counterA = (string)($a['counter'] ?? '');
				$counterB = (string)($b['counter'] ?? '');

				if (
					ctype_digit($counterA) &&
					ctype_digit($counterB)
				) {
					$counterA = ltrim($counterA, '0');
					$counterB = ltrim($counterB, '0');

					if ($counterA === '') $counterA = '0';
					if ($counterB === '') $counterB = '0';

					if (strlen($counterA) !== strlen($counterB)) {
						return strlen($counterA) <=> strlen($counterB);
					}

					return strcmp($counterA, $counterB);
				}

				return strcmp($counterA, $counterB);
        });

        $latestPackets[$mac] = end($packets);
    }

    unset($packets);

    // ---------------------------------
    // 4. بررسی ساختار واقعی SQLite
    // ---------------------------------

    $schema = null;

    try {
        $schema = migration_readonly_schema();
        $report[] = 'DATABASE_SCHEMA_STATUS=OK';
        $report[] = 'DATABASE_SCHEMA_VERSION=' . $schema['version'];
		$report[] = 'DATABASE_APPLICATION_ID=' .
		
		$schema['application_id'];

		$report[] = 'DATABASE_EXISTING_DEVICE_ROWS=' .
			$schema['device_count'];

		$report[] = 'DATABASE_EXISTING_HISTORY_ROWS=' .
			$schema['history_count'];

		if (
			$schema['device_count'] !== 0 ||
			$schema['history_count'] !== 0
		) {
			$errors[] = 'DATABASE_NOT_EMPTY';
		}

		if ($schema['application_id'] !== 0) {
			$errors[] = 'DATABASE_APPLICATION_ID_NOT_ZERO';
		}

    } catch (Throwable $e) {
        $errors[] = $e->getMessage();
        $report[] = 'DATABASE_SCHEMA_STATUS=ERROR';
        $report[] = 'DATABASE_SCHEMA_ERROR=' . $e->getMessage();
    }

    // ---------------------------------
    // 5. ساخت رکوردهای پیشنهادی devices
    // ---------------------------------

    $deviceRows = array();

    foreach ($normalizedDevices as $mac => $state) {

        $packet = $latestPackets[$mac] ?? array();

        $reported = $state['reported'] ?? '';

        if (
            !is_string($reported) ||
            !preg_match('/^[01]*$/', $reported)
        ) {
            $errors[] = 'INVALID_REPORTED_STATE:' . $mac;
            continue;
        }

        $desired = $state['desired'] ?? null;

        if (
            $desired !== null &&
            (
                !is_string($desired) ||
                !preg_match('/^[01]*$/', $desired)
            )
        ) {
            $errors[] = 'INVALID_DESIRED_STATE:' . $mac;
            continue;
        }

		if (
			$desired !== null &&
			strlen($desired) !== strlen($reported)
		) {
			$errors[] = 'DESIRED_LENGTH_MISMATCH:' . $mac;
			continue;
		}

		if (
			isset($packet['relay_count']) &&
			(int)$packet['relay_count'] > 0 &&
			strlen($reported) !== (int)$packet['relay_count']
		) {
			$errors[] = 'REPORTED_RELAY_COUNT_MISMATCH:' . $mac;
			continue;
		}

		$reportedRelays = ($reported === '')
			? array()
			: array_map('intval', str_split($reported));

        $lastCounter = (string)($state['last_counter'] ?? '0');

        if (!ctype_digit($lastCounter)) {
            $errors[] = 'INVALID_LAST_COUNTER:' . $mac;
            continue;
        }

        $lastSeen = (int)($state['last_seen'] ?? 0);

        $knownStateFields = array(
            'reported',
            'ip',
            'last_seen',
            'desired',
            'last_counter',
            'relay_commands',
            'relay_next_version'
        );

        $extraState = array_diff_key(
            $state,
            array_flip($knownStateFields)
        );

        $deviceRows[$mac] = array(
            'mac' => $mac,
            'project_name' => '',
            'ip' => (string)(
                $state['ip'] ??
                $packet['ip'] ??
                ''
            ),

            'device_info' => $packet['device_info'] ?? null,
            'device_info_2' => $packet['device_info_2'] ?? null,
            'device_type' => $packet['device_type'] ?? null,

            'relay_cap' => $packet['relay_cap'] ?? null,
            'touch_cap' => $packet['touch_cap'] ?? null,

            'relay_count' => $packet['relay_count'] ?? null,
            'touch_count' => $packet['touch_count'] ?? null,

            'relays_json' => migration_json($reportedRelays),

            'touches_json' => migration_json(
                $packet['touches'] ?? array()
            ),

            'relay_raw_hex' => $packet['relay_raw_hex'] ?? null,
            'touch_raw_hex' => $packet['touch_raw_hex'] ?? null,

            'timer_count' => $packet['timer_count'] ?? null,

            'has_ackver' => isset($packet['has_ackver'])
                ? (int)(bool)$packet['has_ackver']
                : null,

            'timers_json' => migration_json(
                $packet['timers'] ?? array()
            ),

            'ack_versions_json' => migration_json(
                $packet['ack_versions'] ?? array()
            ),
			'reported' => $reported,
            'desired' => $desired,
            'last_counter' => $lastCounter,
            'last_seen' => $lastSeen,

            'relay_next_version_json' => migration_json(
			(object)($state['relay_next_version'] ?? array())
			),

			'relay_commands_json' => migration_json(
				(object)($state['relay_commands'] ?? array())
			),

            'last_packet_json' => migration_json((object)$packet),

            'packet_length' => $packet['packet_length'] ?? null,
            'raw_hex' => $packet['raw_hex'] ?? null,
            'remote_addr' => $packet['remote_addr'] ?? null,

            'extra_data_json' => migration_json((object)$extraState),

            'created_at' => $lastSeen,
            'updated_at' => $lastSeen
        );
    }

    // ---------------------------------
    // 6. ساخت رویدادهای پیشنهادی history
    // ---------------------------------

    $semanticFields = array(
        'ip',
        'relays',
        'touches',
        'timers',
        'device_info',
        'device_info_2',
        'device_type',
        'relay_cap',
        'touch_cap',
        'relay_count',
        'touch_count',
        'timer_count',
        'has_ackver',
        'ack_versions'
    );

    $historyRows = array();
    $orphanMacs = array();
    $fieldCounts = array_fill_keys($semanticFields, 0);
    $baselineCount = 0;

    foreach ($packetsByMac as $mac => $packets) {

        if (!isset($deviceRows[$mac])) {
            $orphanMacs[$mac] = true;
            continue;
        }

        $previous = null;

        foreach ($packets as $packet) {

            // اولین بسته فقط baseline است.
            if ($previous === null) {
                $baselineCount++;
                $previous = $packet;
                continue;
            }

            $oldValues = array();
            $newValues = array();
            $changedFields = array();

            foreach ($semanticFields as $field) {

                $oldValue = migration_semantic_value(
                    $previous,
                    $field
                );

                $newValue = migration_semantic_value(
                    $packet,
                    $field
                );

                if (
                    migration_signature($oldValue) !==
                    migration_signature($newValue)
                ) {
                    $changedFields[] = $field;
                    $oldValues[$field] = $oldValue;
                    $newValues[$field] = $newValue;
                    $fieldCounts[$field]++;
                }
            }

            if ($changedFields) {

                $historyRows[] = array(
                    'mac' => $mac,
                    'event_time' => migration_packet_time($packet),
                    'event_type' => 'device_state_changed',
                    'source' => 'device',

                    'changed_fields_json' => migration_json(
                        $changedFields
                    ),

                    'old_values_json' => migration_json($oldValues),
                    'new_values_json' => migration_json($newValues),

                    'old_ip' => isset($oldValues['ip'])
                        ? (string)$oldValues['ip']
                        : null,

                    'new_ip' => isset($newValues['ip'])
                        ? (string)$newValues['ip']
                        : null,

                    'packet_json' => migration_json($packet),
                    'remote_addr' => $packet['remote_addr'] ?? null
                );
            }

            $previous = $packet;
        }
    }

    // ---------------------------------
    // 7. گزارش Dry Run
    // ---------------------------------

    $report[] = '';
    $report[] = 'BASELINE_PACKET_COUNT=' . $baselineCount;

    $report[] = 'DRY_RUN_DEVICE_ROWS=' . count($deviceRows);
    $report[] = 'DRY_RUN_HISTORY_ROWS=' . count($historyRows);

    $report[] = 'ORPHAN_HISTORY_DEVICE_COUNT=' .
        count($orphanMacs);
	foreach (array_keys($orphanMacs) as $mac) {
        $report[] = 'ORPHAN_HISTORY_MAC=' . $mac;
        $errors[] = 'HISTORY_DEVICE_NOT_FOUND:' . $mac;
    }

    foreach ($fieldCounts as $field => $count) {
        $report[] = 'FIELD_CHANGE_COUNT_' .
            strtoupper($field) . '=' . $count;
    }

    // ---------------------------------
    // 8. تطبیق آخرین بسته با state
    // ---------------------------------

    foreach ($latestPackets as $mac => $packet) {

        $report[] = '';
        $report[] = 'DEVICE_COMPARISON=' . $mac;

        if (!isset($normalizedDevices[$mac])) {
            $report[] = 'STATE_ENTRY=NOT_FOUND';
            $errors[] = 'LATEST_PACKET_DEVICE_STATE_MISSING:' . $mac;
            continue;
        }

        $state = $normalizedDevices[$mac];

			$historyCounter = (string)($packet['counter'] ?? '');
			$stateCounter = (string)($state['last_counter'] ?? '');

			$counterOrder = migration_compare_decimal(
				$historyCounter,
				$stateCounter
			);

			$report[] = 'HISTORY_LAST_COUNTER=' . $historyCounter;
			$report[] = 'STATE_LAST_COUNTER=' . $stateCounter;

			$report[] = 'COUNTER_MATCH=' .
				(
					$counterOrder === 0
						? 'YES'
						: 'NO'
				);

			$report[] = 'COUNTER_RELATION=' .
				(
					$counterOrder === null
						? 'INVALID'
						: (
							$counterOrder === 0
								? 'EQUAL'
								: (
									$counterOrder < 0
										? 'STATE_AHEAD'
										: 'HISTORY_AHEAD'
								)
						)
				);

			$historyTime = migration_packet_time($packet);
			$stateTime = (int)($state['last_seen'] ?? 0);

			$report[] = 'HISTORY_LAST_TIMESTAMP=' . $historyTime;
			$report[] = 'STATE_LAST_SEEN=' . $stateTime;

			$report[] = 'STATE_TIME_DELTA=' .
				($stateTime - $historyTime);

			if ($counterOrder === null || $counterOrder > 0) {
				$errors[] = 'INVALID_OR_AHEAD_HISTORY_COUNTER:' . $mac;
			}

			if ($stateTime < $historyTime) {
				$errors[] = 'STATE_TIMESTAMP_BEHIND_HISTORY:' . $mac;
			}
			
    }

    // ---------------------------------
    // 9. نتیجه نهایی
    // ---------------------------------

    $report[] = '';
    $report[] = 'DATABASE_FILE=EXISTS';
    $report[] = 'DATABASE_ACCESS=READ_ONLY';
    $report[] = 'DATA_MODIFIED=NO';
    $report[] = 'MIGRATION_EXECUTED=NO';

    $ok = (
        $invalidDevices === 0 &&
        $invalidPackets === 0 &&
        count($orphanMacs) === 0 &&
        count($deviceRows) === count($normalizedDevices) &&
        $schema !== null &&
        count($errors) === 0
    );

    $report[] = 'DRY_RUN_ERROR_COUNT=' . count($errors);

    foreach ($errors as $error) {
        $report[] = 'DRY_RUN_ERROR=' . $error;
    }

    $report[] = 'DRY_RUN_STATUS=' .
        ($ok ? 'OK' : 'WARNING');

    $report[] = 'PREFLIGHT_STATUS=' .
        ($ok ? 'OK' : 'WARNING');

    if ($includePlan) {

    return array(
        'ok' => $ok,
        'report' => $report,
        'device_rows' => $deviceRows,
        'history_rows' => $historyRows,
        'errors' => $errors,

        'state_sha256' => $stateFile['sha256'],
        'history_sha256' => $historyFile['sha256'],

        'captured_at' => $snapshot['captured_at']
			);
		}

		return $report;
}	

function migration_execute_transactional_plan(
    $expectedStateSha256,
    $expectedHistorySha256
)
{
    $gate = storage_gate_acquire();

    try {

        // تهیه Snapshot و اعتبارسنجی مجدد،
        // در حالی که storage_gate همچنان در اختیار ماست.
        $plan = migration_run_preflight(true, true);

        if (
            !is_array($plan) ||
            empty($plan['ok'])
        ) {
            throw new RuntimeException(
                'MIGRATION_PREFLIGHT_FAILED'
            );
        }
		if (
			!is_string($expectedStateSha256) ||
			!is_string($expectedHistorySha256) ||
			!hash_equals(
				$expectedStateSha256,
				$plan['state_sha256']
			) ||
			!hash_equals(
				$expectedHistorySha256,
				$plan['history_sha256']
			)
		) {
			throw new RuntimeException(
				'SOURCE_JSON_CHANGED_AFTER_PREVIEW'
			);
		}

        require_once DIR . '/database.php';

        $pdo = app_db();

        $pdo->exec('PRAGMA foreign_keys = ON');

        $pdo->beginTransaction();

        try {

            // کنترل مجدد دیتابیس داخل تراکنش
            $version = (int)$pdo
                ->query('PRAGMA user_version')
                ->fetchColumn();

            $applicationId = (int)$pdo
                ->query('PRAGMA application_id')
                ->fetchColumn();

            $deviceCount = (int)$pdo
                ->query('SELECT COUNT(*) FROM devices')
                ->fetchColumn();

            $historyCount = (int)$pdo
                ->query('SELECT COUNT(*) FROM device_history')
                ->fetchColumn();

            if ($version !== DB_SCHEMA_VERSION) {
                throw new RuntimeException(
                    'DATABASE_SCHEMA_VERSION_MISMATCH'
                );
            }

            if ($applicationId !== 0) {
                throw new RuntimeException(
                    'DATABASE_APPLICATION_ID_NOT_ZERO'
                );
            }

            if ($deviceCount !== 0 || $historyCount !== 0) {
                throw new RuntimeException(
                    'DATABASE_NOT_EMPTY'
                );
            }

            // ---------------------------------
            // درج دستگاه‌ها
            // ---------------------------------

            $deviceColumns = array(
                'mac',
                'project_name',
                'ip',
                'device_info',
                'device_info_2',
                'device_type',
                'relay_cap',
                'touch_cap',
                'relay_count',
                'touch_count',
                'relays_json',
                'touches_json',
                'relay_raw_hex',
                'touch_raw_hex',
                'timer_count',
                'has_ackver',
                'timers_json',
                'ack_versions_json',
                'reported',
                'desired',
                'last_counter',
                'last_seen',
                'relay_next_version_json',
                'relay_commands_json',
                'last_packet_json',
                'packet_length',
                'raw_hex',
                'remote_addr',
                'extra_data_json',
                'created_at',
                'updated_at'
            );

            $devicePlaceholders = implode(
                ', ',
                array_fill(0, count($deviceColumns), '?')
            );

            $deviceSql =
                'INSERT INTO devices (' .
                implode(', ', $deviceColumns) .
                ') VALUES (' .
                $devicePlaceholders .
                ')';

            $deviceStmt = $pdo->prepare($deviceSql);

            $insertedDevices = 0;

            foreach ($plan['device_rows'] as $row) {
	$values = array();

                foreach ($deviceColumns as $column) {

                    if (!array_key_exists($column, $row)) {
                        throw new RuntimeException(
                            'DEVICE_COLUMN_MISSING: ' . $column
                        );
                    }

                    $values[] = $row[$column];
                }

                $deviceStmt->execute($values);
                $insertedDevices++;
            }

            // ---------------------------------
            // درج تاریخچه
            // ---------------------------------

            $historyColumns = array(
                'mac',
                'event_time',
                'event_type',
                'source',
                'changed_fields_json',
                'old_values_json',
                'new_values_json',
                'old_ip',
                'new_ip',
                'packet_json',
                'remote_addr'
            );

            $historyPlaceholders = implode(
                ', ',
                array_fill(0, count($historyColumns), '?')
            );

            $historySql =
                'INSERT INTO device_history (' .
                implode(', ', $historyColumns) .
                ') VALUES (' .
                $historyPlaceholders .
                ')';

            $historyStmt = $pdo->prepare($historySql);

            $insertedHistory = 0;

            foreach ($plan['history_rows'] as $row) {

                $values = array();

                foreach ($historyColumns as $column) {

                    if (!array_key_exists($column, $row)) {
                        throw new RuntimeException(
                            'HISTORY_COLUMN_MISSING: ' . $column
                        );
                    }

                    $values[] = $row[$column];
                }

                $historyStmt->execute($values);
                $insertedHistory++;
            }

            // ---------------------------------
            // کنترل نتیجه پیش از COMMIT
            // ---------------------------------

            if (
                $insertedDevices !==
                count($plan['device_rows'])
            ) {
                throw new RuntimeException(
                    'DEVICE_INSERT_COUNT_MISMATCH'
                );
            }

            if (
                $insertedHistory !==
                count($plan['history_rows'])
            ) {
                throw new RuntimeException(
                    'HISTORY_INSERT_COUNT_MISMATCH'
                );
            }

            $actualDevices = (int)$pdo
                ->query('SELECT COUNT(*) FROM devices')
                ->fetchColumn();

            $actualHistory = (int)$pdo
                ->query('SELECT COUNT(*) FROM device_history')
                ->fetchColumn();

            if ($actualDevices !== $insertedDevices) {
                throw new RuntimeException(
                    'DEVICE_DATABASE_COUNT_MISMATCH'
                );
            }

            if ($actualHistory !== $insertedHistory) {
                throw new RuntimeException(
                    'HISTORY_DATABASE_COUNT_MISMATCH'
                );
            }

            $foreignKeyErrors = $pdo
                ->query('PRAGMA foreign_key_check')
                ->fetchAll();

            if (count($foreignKeyErrors) !== 0) {
                throw new RuntimeException(
                    'FOREIGN_KEY_CHECK_FAILED'
                );
            }

            // فقط پس از موفقیت همه کنترل‌ها
            $pdo->commit();

            return array(
                'status' => 'OK',
                'devices_inserted' => $insertedDevices,
                'history_inserted' => $insertedHistory
            );

        } catch (Throwable $e) {

            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }

            throw $e;
        }

    } finally {

        storage_gate_release($gate);
    }
}
	
	
	$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

	if ($method !== 'GET' && $method !== 'POST') {
    http_response_code(405);
    exit('ERROR;CODE=METHOD_NOT_ALLOWED');
}

$result = null;
$error = null;
$previewReady = false;
$migrationResult = null;

if ($method === 'POST') {

    admin_verify_csrf();

    try {

        $action = $_POST['action'] ?? '';

        if ($action === 'prepare_confirmation') {

            unset($_SESSION['migration_preview']);

            $plan = migration_run_preflight(true, false);

            $result = $plan['report'];

            if (!empty($plan['ok'])) {

                $_SESSION['migration_preview'] = array(
                    'token' => bin2hex(random_bytes(32)),
                    'state_sha256' => $plan['state_sha256'],
                    'history_sha256' => $plan['history_sha256'],
                    'created_at' => time()
                );

                $previewReady = true;
            }

        } elseif ($action === 'execute_migration') {

            $preview = $_SESSION['migration_preview'] ?? null;

            $postedToken = $_POST['preview_token'] ?? '';

            if (
                !is_array($preview) ||
                !isset($preview['token']) ||
                !is_string($postedToken) ||
                !hash_equals($preview['token'], $postedToken)
            ) {
                throw new RuntimeException(
                    'INVALID_OR_USED_MIGRATION_TOKEN'
                );
            }

            if (
                !isset($preview['created_at']) ||
                time() < $preview['created_at'] ||
                (time() - $preview['created_at']) > 600
            ) {
                unset($_SESSION['migration_preview']);

                throw new RuntimeException(
                    'MIGRATION_PREVIEW_EXPIRED'
                );
            }

            if (
                ($_POST['confirm_migration'] ?? '') !== 'YES'
            ) {
                throw new RuntimeException(
                    'MIGRATION_CONFIRMATION_REQUIRED'
                );
            }

            // توکن یک‌بارمصرف است.
            unset($_SESSION['migration_preview']);

            $migrationResult =
                migration_execute_transactional_plan(
                    $preview['state_sha256'],
                    $preview['history_sha256']
                );

        } else {

            throw new RuntimeException(
                'INVALID_MIGRATION_ACTION'
            );
        }

 } catch (Throwable $e) {

        error_log(
            '[MIGRATION] ' . $e->getMessage()
        );

        if (
            ($action ?? '') === 'execute_migration' &&
            $e->getMessage() === 'SOURCE_JSON_CHANGED_AFTER_PREVIEW'
        ) {

            unset($_SESSION['migration_preview']);

            try {

                // تهیه پیش‌نمایش تازه از اطلاعات فعلی
                $freshPlan = migration_run_preflight(true, false);

                $result = $freshPlan['report'];

                if (!empty($freshPlan['ok'])) {

                    $_SESSION['migration_preview'] = array(
                        'token' => bin2hex(random_bytes(32)),
                        'state_sha256' => $freshPlan['state_sha256'],
                        'history_sha256' => $freshPlan['history_sha256'],
                        'created_at' => time()
                    );

                    $previewReady = true;

                } else {

                    $error = 'FRESH_PREFLIGHT_FAILED';
                }

                http_response_code(200);

            } catch (Throwable $refreshError) {

                error_log(
                    '[MIGRATION] FRESH_PREFLIGHT_ERROR: ' .
                    $refreshError->getMessage()
                );

                $error = 'FRESH_PREFLIGHT_ERROR: ' .
                    $refreshError->getMessage();

                http_response_code(500);
            }

        } else {

            $error = $e->getMessage();
            http_response_code(500);
        }
    }
}
?>
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>بررسی اولیه مهاجرت SQLite</title>
<style>
body {
    font-family: Tahoma, sans-serif;
    background: #f1f5f9;
    margin: 0;
    padding: 20px;
    color: #1e293b;
}
.container {
    max-width: 850px;
    margin: 30px auto;
    background: white;
    padding: 24px;
    border-radius: 12px;
    box-shadow: 0 3px 15px rgba(0,0,0,.07);
}
h2 {
    margin-top: 0;
}
button {
    background: #2563eb;
    color: white;
    border: 0;
    padding: 12px 22px;
    border-radius: 7px;
    font-size: 15px;
    cursor: pointer;
}
pre {
    direction: ltr;
    text-align: left;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    background: #0f172a;
    color: #d1fae5;
    padding: 18px;
    border-radius: 8px;
    line-height: 1.7;
}
.warning {
    background: #fff7ed;
    padding: 12px;
    border-radius: 7px;
    margin: 16px 0;
}
.error {
    background: #fee2e2;
    color: #991b1b;
    padding: 12px;
    border-radius: 7px;
}
</style>
</head>
<body>
<div class="container">

<h2>بررسی اولیه مهاجرت JSON به SQLite</h2>

<p>
بررسی اولیه فقط داده‌ها را می‌خواند.
انتقال اطلاعات به SQLite فقط پس از تأیید نهایی انجام می‌شود.
</p>

<div class="warning">
فایل‌های JSON در جریان مهاجرت حذف یا تغییر داده نمی‌شوند.
اجرای مهاجرت واقعی غیرقابل برگشت خودکار است.
</div>

<?php if ($result === null && $error === null): ?>

<form method="POST">

    <input
        type="hidden"
        name="csrf_token"
        value="<?= migration_h(admin_csrf_token()) ?>"
    >

    <input
        type="hidden"
        name="action"
        value="prepare_confirmation"
    >

    <button type="submit">
        بررسی و آماده‌سازی تأیید مهاجرت
    </button>

</form>

<?php endif; ?>

<?php if ($result !== null): ?>

<h3>گزارش بررسی</h3>
<pre><?= migration_h(implode("\n", $result)) ?></pre>

<?php endif; ?>
<?php if ($previewReady): ?>

<div class="warning">

    بررسی موفق بود و مرحله آماده‌سازی تأیید انجام شد.

    <br>
هنوز هیچ داده‌ای به SQLite منتقل نشده است.

<br>

فرآیند مهاجرت آماده اجراست و فقط با تأیید نهایی شما آغاز خواهد شد.
</div>

<?php endif; ?>

<?php if ($previewReady): ?>
<h3>تأیید نهایی مهاجرت</h3>

<div class="warning">
    با تأیید این مرحله، اطلاعات JSON به SQLite منتقل می‌شوند.
    این عملیات فقط یک بار مجاز است.
</div>

<form method="POST">

    <input
        type="hidden"
        name="csrf_token"
        value="<?= migration_h(admin_csrf_token()) ?>"
    >

    <input
        type="hidden"
        name="action"
        value="execute_migration"
    >

    <input
        type="hidden"
        name="preview_token"
        value="<?= migration_h(
            $_SESSION['migration_preview']['token']
        ) ?>"
    >

    <label>
        <input
            type="checkbox"
            name="confirm_migration"
            value="YES"
            required
        >
        انتقال اطلاعات به SQLite را تأیید می‌کنم.
    </label>

    <br><br>

    <button type="submit">
        اجرای نهایی مهاجرت
    </button>

</form>

<?php endif; ?>

<?php if ($migrationResult !== null): ?>

<h3>نتیجه مهاجرت</h3>

<pre><?= migration_h(
    "MIGRATION_STATUS=" . $migrationResult['status'] . "\n" .
    "DEVICES_INSERTED=" . $migrationResult['devices_inserted'] . "\n" .
    "HISTORY_INSERTED=" . $migrationResult['history_inserted']
) ?></pre>

<?php endif; ?>

<?php if ($error !== null): ?>

<div class="error">
    بررسی با خطا متوقف شد:
    <?= migration_h($error) ?>
</div>

<?php endif; ?>

</div>
</body>
</html>
