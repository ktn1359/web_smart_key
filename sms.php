<?php
declare(strict_types=1);



function send_sms(string $mobile, string $message): bool
{
    if (!function_exists('curl_init')) {
        return false;
    }

    $apiKey = getenv('IPPANEL_API_KEY') ?: 'YTJmYWNlY2MtZmU2OC00YmE1LTg4MWYtNDQxMDg5NjU2MjU0M2JkZGZkNDA3MTE5MjVhNWY3MGE2ZjAzOTk4ZTM0Mzg=';
    $patternCode = getenv('IPPANEL_PATTERN_CODE') ?: 'mogwqc5de23bdwz';
    $from = getenv('IPPANEL_FROM_NUMBER') ?: '+983000505';
    if ($apiKey === '' || $patternCode === '' || trim($mobile) === '') {
        return false;
    }

    $payload = [
        'sending_type' => 'pattern',
        'from_number' => $from,
        'code' => $patternCode,
        'recipients' => [trim($mobile)],
        'params' => ['code' => (string)$message],
    ];
    $body = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    if ($body === false) {
        return false;
    }

    $ch = curl_init('https://edge.ippanel.com/v1/api/send');
    if ($ch === false) {
        return false;
    }
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => $body,
        CURLOPT_HTTPHEADER => [
            'Authorization: ' . $apiKey,
            'Content-Type: application/json',
            'Accept: application/json',
        ],
        CURLOPT_CONNECTTIMEOUT => 10,
        CURLOPT_TIMEOUT => 30,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
    ]);

    $response = curl_exec($ch);
    $httpCode = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $curlError = curl_errno($ch);
    curl_close($ch);
    if ($response === false || $curlError !== 0 || $httpCode < 200 || $httpCode >= 300) {
        return false;
    }

    $result = json_decode($response, true);
    if (!is_array($result) || json_last_error() !== JSON_ERROR_NONE) {
        return false;
    }

    // Only accept explicit success indicators; a generic data field is not proof of delivery.
    $status = $result['status'] ?? $result['meta']['status'] ?? null;
    $success = $result['success'] ?? $result['meta']['success'] ?? null;
    if ($success === true || $success === 1 || $success === '1') {
        return true;
    }
    if (in_array($status, [true, 1, '1', 200, '200', 'success', 'SUCCESS'], true)) {
        return true;
    }
    return false;
}
