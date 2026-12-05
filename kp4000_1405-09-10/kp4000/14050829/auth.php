<?php

function decimal_compare($a, $b)
{
    $a = ltrim((string)$a, '0');
    $b = ltrim((string)$b, '0');

    if ($a === '') $a = '0';
    if ($b === '') $b = '0';

    if (strlen($a) < strlen($b)) return -1;
    if (strlen($a) > strlen($b)) return 1;

    return strcmp($a, $b);
}

function is_valid_counter($counter)
{
    return is_string($counter)
        && preg_match('/^[1-9][0-9]{0,19}$/', $counter)
        && decimal_compare(
            $counter,
            '18446744073709551615'
        ) <= 0;
}

function get_device_secret($mac)
{
    $secrets = require BASE_DIR . '/device_secrets.php';

    if (!is_array($secrets) || !isset($secrets[$mac])) {
        fail(401, 'UNKNOWN_DEVICE');
    }

    $secretHex = $secrets[$mac];

    if (!is_string($secretHex) ||
        !preg_match('/^[0-9A-Fa-f]{64}$/', $secretHex)) {
        fail(500, 'INVALID_DEVICE_SECRET');
    }

    return hex2bin($secretHex);
}

function verify_device_hmac($data, $signature, $secret)
{
    $expected = hash_hmac('sha256', $data, $secret, true);

    if (!hash_equals($expected, $signature)) {
        fail(401, 'INVALID_HMAC');
    }
}

function signed_relay_response($counter, $relay, $secret, $cmdver = null)
{
    // پروتکل قدیمیِ بدون COUNTER پاسخ ساده می‌خواهد.
    if ($counter === null) {
        return $relay;
    }

    $signingData =
        "SERVER_TO_DEVICE" . "\0" .
        $counter . "\0" .
        $relay;

    if ($cmdver !== null) {
        $signingData .= "\0" . $cmdver;
    }

    $signature = strtoupper(bin2hex(
        hash_hmac('sha256', $signingData, $secret, true)
    ));

    return 'COUNTER=' . $counter .
        '&RELAY=' . $relay .
        ($cmdver !== null ? '&CMDVER=' . $cmdver : '') .
        '&SIGNATURE=' . $signature;
}
