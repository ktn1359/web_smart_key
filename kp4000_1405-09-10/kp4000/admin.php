<?php

function handle_admin_get()
{
    $isAdmin = isset($_GET['set']) || isset($_GET['last']);

    if ($isAdmin &&
        ADMIN_KEY !== '' &&
        (!isset($_GET['key']) ||
         !is_string($_GET['key']) ||
         !hash_equals(ADMIN_KEY, $_GET['key']))) {
        fail(403, 'FORBIDDEN');
    }

    if (isset($_GET['set'])) {
        $mac = isset($_GET['mac']) && is_string($_GET['mac'])
            ? strtoupper(trim($_GET['mac']))
            : '';

        $set = is_string($_GET['set'])
            ? trim($_GET['set'])
            : '';

        if (!preg_match(
            '/^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/',
            $mac
        )) {
            fail(400, 'BAD_MAC');
        }

        if ($set !== 'clear' &&
            !preg_match('/^[01]{1,16}$/', $set)) {
            fail(400, 'BAD_STATE');
        }

        $staleAge = null;
        $stateLengthError = false;
        $versionError = false;

        $ok = json_update(
            STATE_FILE,
            function (array $all) use (
                $mac,
                $set,
                &$staleAge,
                &$stateLengthError,
                &$versionError
            ) {
                $entry = (isset($all[$mac]) && is_array($all[$mac]))
                    ? $all[$mac]
                    : array();

                $lastSeen = isset($entry['last_seen'])
                    ? (int)$entry['last_seen']
                    : 0;

                $age = $lastSeen > 0
                    ? max(0, time() - $lastSeen)
                    : -1;

                if ($age < 0 || $age > 20) {
                    $staleAge = $age;
                    return $all;
                }

                if ($set === 'clear') {
                    $entry['desired'] = null;
                    clear_relay_command_shadow($entry);
                } else {
                    $reported = isset($entry['reported'])
                        ? $entry['reported']
                        : '';

                    if (!is_string($reported) ||
                        !preg_match('/^[01]{1,16}$/', $reported) ||
                        strlen($reported) !== strlen($set)) {
                        $stateLengthError = true;
                        return $all;
                    }

                    if (!queue_relay_command_shadow($entry, $set)) {
                        $versionError = true;
                        return $all;
                    }

                    $entry['desired'] = $set;
                }

                $all[$mac] = $entry;
                return $all;
            }
        );

        if (!$ok) {
            fail(500, 'STORAGE_ERROR', 'FILE=state');
        }

        if ($staleAge !== null) {
            fail(409, 'DEVICE_STALE', 'AGE=' . $staleAge);
        }

        if ($stateLengthError) {
            fail(400, 'BAD_STATE_LENGTH');
        }

        if ($versionError) {
            fail(409, 'RELAY_VERSION_EXHAUSTED');
        }

        respond(200, 'OK;SET=' . $set . ';MAC=' . $mac);
    }

    if (isset($_GET['last'])) {
        $raw = @file_get_contents(HISTORY_FILE);
        $history = ($raw !== false && $raw !== '')
            ? json_decode($raw, true)
            : array();

        if (!is_array($history) || count($history) === 0) {
            fail(404, 'NO_HISTORY');
        }

        http_response_code(200);
        header('Content-Type: application/json; charset=UTF-8');
        header('Cache-Control: no-store');

        echo json_encode(
            $history[0],
            JSON_PRETTY_PRINT |
            JSON_UNESCAPED_UNICODE |
            JSON_UNESCAPED_SLASHES
        );
        exit;
    }

    respond(
        200,
        'OK;test.php;POST a Key-Value status packet here'
    );
}
