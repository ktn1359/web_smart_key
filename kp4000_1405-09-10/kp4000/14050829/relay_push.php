<?php

function handle_relay_push()
{
    $post = $_POST;

    if (!isset($post['MAC']) ||
        !is_string($post['MAC']) ||
        !preg_match('/^[0-9A-Fa-f]{12}$/', $post['MAC'])) {
        fail(400, 'BAD_MAC');
    }

    if (!isset($post['CHANNEL']) ||
        !is_string($post['CHANNEL']) ||
        !preg_match('/^(0|[1-9][0-9]?)$/', $post['CHANNEL'])) {
        fail(400, 'BAD_CHANNEL');
    }

    if (!isset($post['STATE']) ||
        !is_string($post['STATE']) ||
        !preg_match('/^[01]$/', $post['STATE'])) {
        fail(400, 'BAD_STATE');
    }

    if (!isset($post['COUNTER']) ||
        !is_valid_counter($post['COUNTER'])) {
        fail(400, 'BAD_COUNTER');
    }

    if (!isset($post['SIGNATURE']) ||
        !is_string($post['SIGNATURE']) ||
        !preg_match('/^[0-9A-Fa-f]{64}$/', $post['SIGNATURE'])) {
        fail(400, 'BAD_SIGNATURE');
    }

    $macHex = strtoupper($post['MAC']);
    $macRaw = hex2bin($macHex);
    $mac = implode(':', str_split($macHex, 2));

    $channel = (int)$post['CHANNEL'];
    $state = (int)$post['STATE'];
    $counter = $post['COUNTER'];
    $signature = hex2bin($post['SIGNATURE']);

    $secret = get_device_secret($mac);
    $payload = $macRaw . chr($channel) . chr($state);

    $signingData =
        "DEVICE_TO_SERVER" . "\0" .
        $counter . "\0" .
        $payload;

    verify_device_hmac($signingData, $signature, $secret);

    $response = '';
    $counterAccepted = true;
    $serverLastCounter = null;

    $stateOk = json_update(
        STATE_FILE,
        function (array $all) use (
            $mac,
            $channel,
            $state,
            $counter,
            &$response,
            &$counterAccepted,
            &$serverLastCounter
        ) {
            $entry = (isset($all[$mac]) && is_array($all[$mac]))
                ? $all[$mac]
                : array();

            if (isset($entry['last_counter'])) {
                $lastCounter = $entry['last_counter'];
                $serverLastCounter = $lastCounter;

                if (!is_valid_counter($lastCounter) ||
                    decimal_compare($counter, $lastCounter) <= 0) {
                    $counterAccepted = false;
                    return $all;
                }
            }

            if (!isset($entry['reported']) ||
                !is_string($entry['reported']) ||
                !preg_match('/^[01]+$/', $entry['reported'])) {
                $counterAccepted = false;
                return $all;
            }

            $reported = $entry['reported'];

            if ($channel >= strlen($reported)) {
                $counterAccepted = false;
                return $all;
            }

            $reported[$channel] = (string)$state;

            $desired = isset($entry['desired'])
                ? $entry['desired']
                : null;

            if (is_string($desired) &&
                strlen($desired) === strlen($reported) &&
                preg_match('/^[01]+$/', $desired)) {
                $desired[$channel] = (string)$state;

                if ($desired === $reported) {
                    $desired = null;
                }
            } else {
                $desired = null;
            }

            $entry['reported'] = $reported;
            $entry['desired'] = $desired;
            $entry['last_seen'] = time();
            $entry['last_counter'] = $counter;

            $response = $reported;
            $all[$mac] = $entry;

            return $all;
        }
    );

    if (!$stateOk) {
        fail(500, 'STATE_STORAGE_ERROR');
    }

    if (!$counterAccepted) {
        fail(
            409,
            'REPLAY_OR_STALE_COUNTER',
            $serverLastCounter !== null
                ? 'LAST_COUNTER=' . $serverLastCounter
                : ''
        );
    }

    respond(
        200,
        signed_relay_response($counter, $response, $secret)
    );
}
