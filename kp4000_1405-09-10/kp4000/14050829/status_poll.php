<?php
require_once __DIR__ . '/sqlite_store.php';


function handle_status_poll()
{
    $post = $_POST;

    if (!is_array($post) || empty($post)) {
        fail(400, 'NO_DATA');
    }

    $macRaw = read_hex_field($post, 'MAC', 6);
    $ipRaw = read_hex_field($post, 'IP', 4);
    $deviceRaw = read_hex_field($post, 'DEVICE', 1);
    $deviceInfo2Raw = read_hex_field($post, 'DEVICE_INFO_2', 1);

    $mac = strtoupper(
        implode(':', str_split(bin2hex($macRaw), 2))
    );

    $deviceInfo = ord($deviceRaw[0]);
    $deviceInfo2 = ord($deviceInfo2Raw[0]);

    $relayCount = decode_channels(($deviceInfo >> 4) & 0x03);
    $touchCount = decode_channels(($deviceInfo >> 6) & 0x03);

    if ($relayCount === 0 || $touchCount === 0) {
        fail(400, 'UNSUPPORTED_CAPABILITY');
    }

    $relayBytes = ($relayCount + 7) >> 3;
    $touchBytes = ($touchCount + 7) >> 3;

    $relayRaw = read_hex_field($post, 'RELAY', $relayBytes);
    $touchRaw = read_hex_field($post, 'TOUCH', $touchBytes);

    if (!isset($post['TIMER_COUNT']) ||
        !is_string($post['TIMER_COUNT']) ||
        !preg_match(
            '/^(0|[1-9][0-9]{0,2})$/',
            $post['TIMER_COUNT']
        )) {
        fail(400, 'BAD_TIMER_COUNT');
    }

    $timerCount = (int)$post['TIMER_COUNT'];

    if ($timerCount > 32) {
        fail(400, 'TOO_MANY_TIMERS', 'COUNT=' . $timerCount);
    }

    $timersRaw = '';

    for ($i = 0; $i < $timerCount; $i++) {
        $timersRaw .= read_hex_field($post, 'TIMER' . $i, 12);
    }

    $hasAckVer = isset($post['ACKVER']);
    $ackRaw = $hasAckVer
        ? read_hex_field($post, 'ACKVER', $relayCount * 4)
        : '';

    $signature = read_hex_field($post, 'SIGNATURE', 32);

    $useCounter = array_key_exists('COUNTER', $post);
    $counter = null;

    if ($useCounter) {
        $counter = $post['COUNTER'];

        if (!is_valid_counter($counter)) {
            fail(400, 'BAD_COUNTER');
        }
    } elseif (!ALLOW_LEGACY_POST || $hasAckVer) {
        fail(400, 'COUNTER_REQUIRED');
    }

    // ترتیب بایت‌ها باید دقیقاً با Firmware یکسان بماند.
    $payload =
        $macRaw .
        $ipRaw .
        $deviceRaw .
        $deviceInfo2Raw .
        $relayRaw .
        $touchRaw .
        chr($timerCount) .
        $timersRaw .
        $ackRaw;

    $rawSigned = $payload . $signature;
    $secret = get_device_secret($mac);

    $signingData = $useCounter
        ? "DEVICE_TO_SERVER" . "\0" .
          $counter . "\0" . $payload
        : $payload;

    verify_device_hmac($signingData, $signature, $secret);

    $p = parse_packet($payload);
    $reported = implode('', $p['relays']);
    $mac = $p['mac'];
    $ip = $p['ip'];

    $record = array_merge(
        array(
            'received_at'   => date('Y-m-d H:i:s'),
            'timestamp'     => time(),
            'remote_addr'   => isset($_SERVER['REMOTE_ADDR'])
                ? $_SERVER['REMOTE_ADDR']
                : '',
            'packet_length' => strlen($rawSigned),
            'raw_hex'       => strtoupper(bin2hex($rawSigned)),
            'relay_string'  => $reported
        ),
        $p
    );

    if ($useCounter) {
        $record['counter'] = $counter;
    }

    $response = $reported;
    $commandVersions = array_fill(0, $relayCount, '0');
    $counterAccepted = true;
    $serverLastCounter = null;

    $stateOk = json_update(
        STATE_FILE,
        function (array $all) use (
            $mac,
            $reported,
            $ip,
            $useCounter,
            $counter,
            $deviceInfo2,
            $hasAckVer,
            $relayCount,
            $p,
            &$response,
            &$commandVersions,
            &$counterAccepted,
            &$serverLastCounter
        ) {
            $entry = (isset($all[$mac]) && is_array($all[$mac]))
                ? $all[$mac]
                : array();

            if ($useCounter && isset($entry['last_counter'])) {
                $lastCounter = $entry['last_counter'];
                $serverLastCounter = $lastCounter;

                if (!is_valid_counter($lastCounter) ||
                    decimal_compare($counter, $lastCounter) <= 0) {
                    $counterAccepted = false;
                    return $all;
                }
            }

            $lastSeen = isset($entry['last_seen'])
                ? (int)$entry['last_seen']
                : 0;

            $deviceStale = $lastSeen <= 0 ||
                time() - $lastSeen > 20;

            $desired = isset($entry['desired'])
                ? $entry['desired']
                : null;

            // RESET_OCCURRED | POLL_FAILURE | WIFI_DISCONNECTED
            $recoveryEvents = ($deviceInfo2 & 0x70) !== 0;

            if ($deviceStale || $recoveryEvents) {
                $desired = null;
            }

            if (!$hasAckVer) {
                if (is_string($desired) &&
                    strlen($desired) === strlen($reported) &&
                    preg_match('/^[01]+$/', $desired)) {
                    if ($desired === $reported) {
                        $desired = null;
                    } else {
                        $response = $desired;
                    }
                } else {
                    $desired = null;
                }
            } else {
                $desired = null;
            }

            $commandsDesired = apply_relay_commands(
                $entry,
                $reported,
                $relayCount,
                $p['ack_versions'],
                $response,
                $commandVersions
            );

            // همان ترتیب اولویت کد اصلی: فرمان کانالی بر desired مقدم است.
            $desired = $commandsDesired;

            $entry['reported'] = $reported;
            $entry['ip'] = $ip;
            $entry['last_seen'] = time();
            $entry['desired'] = $desired;

            if ($useCounter) {
                $entry['last_counter'] = $counter;
            }

            $all[$mac] = $entry;
            return $all;
        }
    );

    if (!$stateOk) {
        fail(500, 'STATE_STORAGE_ERROR');
    }

    // بعد از این خط: if (!$stateOk) { fail(500, 'STATE_STORAGE_ERROR'); }

    // --- افزودن ذخیره در SQLite ---
    try {
        // پس از استخراج متغیرهای $mac, $ip, $relayByte, $relays و غیره:
        sqliteSaveStatus([
            'mac'          => $mac,
            'ip'           => $ip,
            'received_at'  => date('Y-m-d H:i:s'),
            'device_type'  => $deviceType ?? '',
            'device_info_2'=> $deviceInfo2 ?? '',
            'relay_count'  => $relayCount ?? 0,
            'touch_count'  => $touchCount ?? 0,
            'timer_count'  => $timerCount ?? 0,
            'relays'       => $relays ?? []
        ]);
        // آماده‌سازی آرایه برای SQLite (مطابق با ساختار ماژول من)
        $sqliteData = [
            'mac'           => $mac, // متغیر $mac که در کد شما دکد شده
            'ip'            => $ip,  // متغیر $ip
            'device_type'   => $p['device'], // از متغیر $p که حاصل parse_packet است
            'device_info_2' => $deviceInfo2,
            'relay_count'   => $relayCount,
            'touch_count'   => $touchCount,
            'relays'        => $p['relays'], // آرایه عددی [1=>0, 2=>1, ...]
            'touches'       => $p['touches'],
            'timer_count'   => $p['timer_count'],
            'timers'        => isset($p['timers']) ? $p['timers'] : []
        ];

        sqliteSaveStatus($sqliteData);
    } catch (Throwable $e) {
        error_log("SQLite Save Error: " . $e->getMessage());
    }
    // -----------------------------


    if (!$counterAccepted) {
        fail(
            409,
            'REPLAY_OR_STALE_COUNTER',
            $serverLastCounter !== null
                ? 'LAST_COUNTER=' . $serverLastCounter
                : ''
        );
    }

    $historyOk = json_update(
        HISTORY_FILE,
        function (array $history) use ($record) {
            array_unshift($history, $record);
            return array_slice($history, 0, MAX_HISTORY);
        }
    );

    if (!$historyOk) {
        header('X-Storage-Error: history');
    }

    header('X-Packet-Length: ' . strlen($rawSigned));
    header('X-Timer-Count: ' . $p['timer_count']);

    $cmdver = $hasAckVer
        ? implode(',', $commandVersions)
        : null;

    respond(
        200,
        signed_relay_response(
            $counter,
            $response,
            $secret,
            $cmdver
        )
    );
}
