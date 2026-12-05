<?php

/**
 * $callback(array $data): array
 * خروجی false یعنی عملیات ذخیره‌سازی ناموفق بوده است.
 */
function json_update($file, $callback)
{
    $fp = @fopen($file, 'c+');

    if (!$fp) {
        error_log('test.php: cannot open ' . $file);
        return false;
    }

    if (!flock($fp, LOCK_EX)) {
        fclose($fp);
        return false;
    }

    $raw = stream_get_contents($fp);
    $data = ($raw !== false && $raw !== '')
        ? json_decode($raw, true)
        : array();

    if (!is_array($data)) {
        $data = array();
    }

    $data = $callback($data);
    $json = json_encode(
        $data,
        JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
    );

    if ($json === false) {
        flock($fp, LOCK_UN);
        fclose($fp);
        return false;
    }

    rewind($fp);
    ftruncate($fp, 0);

    $written = 0;
    $length = strlen($json);

    while ($written < $length) {
        $n = fwrite($fp, substr($json, $written));

        if ($n === false || $n === 0) {
            flock($fp, LOCK_UN);
            fclose($fp);
            return false;
        }

        $written += $n;
    }

    $ok = fflush($fp);
    flock($fp, LOCK_UN);
    fclose($fp);

    return $ok;
}
