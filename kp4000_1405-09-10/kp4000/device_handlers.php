<?php

// -----------------------------------------------------
// Device Handlers
// پردازش درخواست‌های دریافتی از دستگاه
// -----------------------------------------------------

function handle_relay_push()
{
    $post = $_POST;

    if (!isset($post['MAC']) ||
        !preg_match('/^[0-9A-Fa-f]{12}$/', $post['MAC'])) {
        fail(400, 'BAD_MAC');
    }

    if (!isset($post['CHANNEL']) ||
        !preg_match('/^(0|[1-9][0-9]?)$/', $post['CHANNEL'])) {
        fail(400, 'BAD_CHANNEL');
    }

    if (!isset($post['STATE']) ||
        !preg_match('/^[01]$/', $post['STATE'])) {
        fail(400, 'BAD_STATE');
    }

    if (!isset($post['COUNTER']) ||
        !is_valid_counter($post['COUNTER'])) {
        fail(400, 'BAD_COUNTER');
    }

    if (!isset($post['SIGNATURE']) ||
        !preg_match('/^[0-9A-Fa-f]{64}$/', $post['SIGNATURE'])) {
        fail(400, 'BAD_SIGNATURE');
    }

    $macHex = strtoupper($post['MAC']);
    $macRaw = hex2bin($macHex);
    $mac = strtoupper(implode(':', str_split($macHex, 2)));

    $channel = (int)$post['CHANNEL'];
    $state = (int)$post['STATE'];
    $counter = $post['COUNTER'];
    $signature = hex2bin($post['SIGNATURE']);

    $secret = load_device_secret($mac);

    $payload = $macRaw . chr($channel) . chr($state);

    if (!verify_device_hmac(
        $secret,
        $counter,
        $payload,
        $signature
    )) {
        fail(401, 'INVALID_HMAC');
    }

    $updatedStateEntry = null;
    $response = '';
    $counterAccepted = true;
    $serverLastCounter = null;

    $storageGate = storage_gate_acquire();

	
	    $sqliteCommandState = null;

    try {
        $sqliteCommandState = sqlite_get_device_commands($mac);
    } catch (Throwable $e) {
        error_log(
            '[SQLITE COMMAND READ] MAC=' . $mac .
            ' ERROR=' . $e->getMessage()
        );
    }

    $stateOk = json_update(
        STATE_FILE,
        function (array $all) use (
            $mac,
            $channel,
            $state,
            $counter,
            &$response,
            &$counterAccepted,
            &$serverLastCounter,
            &$updatedStateEntry,
			$sqliteCommandState         
        ) {
            $updated = apply_relay_push_state(
                $all,
                $mac,
                $channel,
                $state,
                $counter,
                $response,
                $counterAccepted,
                $serverLastCounter,
				$sqliteCommandState                
            );

            $updatedStateEntry = $updated[$mac] ?? null;
            return $updated;
        }
    );

    

        if (!$stateOk) {
        storage_gate_release($storageGate);
        fail(500, 'STATE_STORAGE_ERROR');
    }

    if (!$counterAccepted) {
		        storage_gate_release($storageGate);
        if ($serverLastCounter !== null) {
            fail(
                409,
                'REPLAY_OR_STALE_COUNTER',
                'LAST_COUNTER=' . $serverLastCounter
            );
        }

        fail(409, 'REPLAY_OR_STALE_COUNTER');
    }

    // SQLite sync only after accepted counter
    if (
    is_array($updatedStateEntry) &&
    is_array($sqliteCommandState)
		) {
        sqlite_sync_device_state(
            $mac,
            $updatedStateEntry,
            null,
            'relay_push'
        );
    }
	
		storage_gate_release($storageGate);
    
	$cmdverText = implode(
        ',',
        array_fill(0, strlen($response), '0')
    );

    $responseBody = build_signed_device_response(
        $counter,
        $response,
        $cmdverText,
        $secret
    );

    respond(200, $responseBody);
}



// ---------------------------------------------------------------------
// دریافت بسته از دستگاه
// ---------------------------------------------------------------------
function handle_device_post()
{
    $post = $_POST;
   // unset($post['TOUCH']);
	if (isset($post['COMMAND'])) {
        if ($post['COMMAND'] === 'RELAY') {
            handle_relay_push();
        }

        fail(400, 'UNKNOWN_COMMAND');
    }
    if (!is_array($post) || empty($post)) {
        fail(400, 'NO_DATA');
    }

    // خواندن و تبدیل فیلد HEX به داده باینری
    $readHex = function ($name, $byteLength) use ($post) {
        if (!isset($post[$name]) || !is_string($post[$name])) {
            fail(400, 'MISSING_FIELD', 'FIELD=' . $name);
        }

        $value = $post[$name];

        if (!preg_match('/^[0-9A-Fa-f]+$/', $value) ||
            strlen($value) !== ($byteLength * 2)) {
            fail(400, 'BAD_HEX_FIELD', 'FIELD=' . $name);
        }

        $decoded = hex2bin($value);

        if ($decoded === false) {
            fail(400, 'BAD_HEX_FIELD', 'FIELD=' . $name);
        }

        return $decoded;
    };

    // فیلدهای هویتی
    $macRaw    = $readHex('MAC', 6);
    $ipRaw     = $readHex('IP', 4);
    $deviceRaw = $readHex('DEVICE', 1);
	$deviceInfo2Raw = $readHex('DEVICE_INFO_2', 1);
	$deviceInfo2 = ord($deviceInfo2Raw[0]);

    $mac = strtoupper(
        implode(':', str_split(bin2hex($macRaw), 2))
    );

    // استخراج ظرفیت رله و تاچ از DeviceInfo
    $deviceInfo = ord($deviceRaw[0]);

    $relayCap = ($deviceInfo >> 4) & 0x03;
    $touchCap = ($deviceInfo >> 6) & 0x03;

    $relayCount = decode_channels($relayCap);
    $touchCount = decode_channels($touchCap);

    if ($relayCount === 0 || $touchCount === 0) {
        fail(400, 'UNSUPPORTED_CAPABILITY');
    }

    $relayBytes = ($relayCount + 7) >> 3;
    $touchBytes = ($touchCount + 7) >> 3;

    // وضعیت رله و تاچ
    $relayRaw = $readHex('RELAY', $relayBytes);
    $touchRaw = $readHex('TOUCH', $touchBytes);

    // تعداد تایمرها
    if (!isset($post['TIMER_COUNT']) ||
        !is_string($post['TIMER_COUNT']) ||
        !preg_match('/^(0|[1-9][0-9]{0,2})$/', $post['TIMER_COUNT'])) {
        fail(400, 'BAD_TIMER_COUNT');
    }

    $timerCount = (int)$post['TIMER_COUNT'];

    if ($timerCount > 32) {
        fail(400, 'TOO_MANY_TIMERS', 'COUNT=' . $timerCount);
    }

    // بازسازی رکوردهای تایمر
    $timersRaw = '';

    for ($i = 0; $i < $timerCount; $i++) {
        $field = 'TIMER' . $i;
        $timersRaw .= $readHex($field, 12);
    }

		// Final protocol: ACKVER is mandatory ACKVERی کردن کانتر
		if (!isset($post['ACKVER'])) {
			fail(400, 'ACKVER_REQUIRED');
		}

		$ackRaw = $readHex('ACKVER', $relayCount * 4);


    // دریافت امضای HMAC و تشخیص نسخه پروتکل
    $signature = $readHex('SIGNATURE', 32);

		// Final protocol: COUNTER is mandatory. اجباری کردن کانتر
		if (!isset($post['COUNTER']) ||
			!is_valid_counter($post['COUNTER'])) {
			fail(400, 'COUNTER_REQUIRED');
		}


		$counter = $post['COUNTER'];
		
    // بازسازی بسته باینری اصلی، دقیقاً با ترتیب Firmware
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



	// دریافت Secret اختصاصی دستگاه
	$secret = load_device_secret($mac);

		if (!verify_device_hmac(
			$secret,
			$counter,
			$payload,
			$signature
		)) {
			fail(401, 'INVALID_HMAC');
		}

    // تجزیه بسته باینری بازسازی‌شده
    $p = parse_packet($payload);

    $reported = implode('', $p['relays']);

    $record = array_merge(array(
        'received_at'   => date('Y-m-d H:i:s'),
        'timestamp'     => time(),
        'remote_addr'   => isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '',
        'packet_length' => strlen($rawSigned),
        'raw_hex'       => strtoupper(bin2hex($rawSigned)),
        'relay_string'  => $reported
    ), $p);

		$record['counter'] = $counter;

    // به‌روزرسانی اتمیک وضعیت دستگاه و پذیرش Counter
    $mac = $p['mac'];
    $ip = $p['ip'];
	$response = $reported;
	$commandVersions = array_fill(0, $relayCount, '0');

	$ackVersions = isset($p['ack_versions'])
		? $p['ack_versions']
		: array();

	$updatedStateEntry = null;
	$counterAccepted = true;
	$serverLastCounter = null;
	$storageGate = storage_gate_acquire();
	    $sqliteCommandState = null;

    try {
        $sqliteCommandState = sqlite_get_device_commands($mac);
    } catch (Throwable $e) {
        error_log(
            '[SQLITE COMMAND READ] MAC=' . $mac .
            ' ERROR=' . $e->getMessage()
        );
    }
	
	
	$stateOk = json_update(
        STATE_FILE,
        function (array $all) use (
            $mac,
            $reported,
            $ip,
            $counter,
            $deviceInfo2,
            &$response,
            &$counterAccepted,
            &$serverLastCounter,
            &$commandVersions,
            $ackVersions,
            $relayCount,
			&$updatedStateEntry,
			            $sqliteCommandState
        ) {

			$updated = apply_device_post_state(
				$all,
				$mac,
				$reported,
				$ip,
				$counter,
				$deviceInfo2,
				$response,
				$counterAccepted,
				$serverLastCounter,
				$commandVersions,
				$ackVersions,
				$relayCount,
				                $sqliteCommandState
			);
			$updatedStateEntry = $updated[$mac] ?? null;
			return $updated;
        }
    );
	
		if (!$stateOk) {
		storage_gate_release($storageGate);
		fail(500, 'STATE_STORAGE_ERROR');
			}

 

			if (!$counterAccepted) {

				storage_gate_release($storageGate);

				if ($serverLastCounter !== null) {
					fail(
						409,
						'REPLAY_OR_STALE_COUNTER',
						'LAST_COUNTER=' . $serverLastCounter
					);
				}

				fail(409, 'REPLAY_OR_STALE_COUNTER');
			}

				// ذخیره تاریخچه فقط پس از پذیرش Counter
			$historyOk = json_update(	
			HISTORY_FILE,				
			function (array $h) use ($record) {
			array_unshift($h, $record);						
			return array_slice($h, 0, MAX_HISTORY);
			}		
		);		
	

		// همگام‌سازی وضعیت دستگاه با SQLite
		// مستقل از موفقیت یا شکست تاریخچه JSON
		if (
    is_array($updatedStateEntry) &&
    is_array($sqliteCommandState)
		) {
			sqlite_sync_device_state(
				$mac,
				$updatedStateEntry,
				$record,
				'device'
			);
		}

		storage_gate_release($storageGate);

		if (!$historyOk) {
			header('X-Storage-Error: history');
		}

    header('X-Packet-Length: ' . strlen($rawSigned));
    header('X-Timer-Count: ' . $p['timer_count']);



		// پاسخ نسخه جدید: امضای مستقل سرور

		$cmdverText = implode(',', $commandVersions);

		$responseBody = build_signed_device_response(
			$counter,
			$response,
			$cmdverText,
			$secret
		);

		respond(200, $responseBody);


}

