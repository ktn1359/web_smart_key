<?php

function queue_relay_command_shadow(&$entry, $desired)
{
    if (!is_string($desired) ||
        !preg_match('/^[01]{1,16}$/', $desired)) {
        return false;
    }

    $reported = isset($entry['reported'])
        ? $entry['reported']
        : '';

    if (!is_string($reported) ||
        strlen($reported) !== strlen($desired) ||
        !preg_match('/^[01]+$/', $reported)) {
        return false;
    }

    $next = (isset($entry['relay_next_version']) &&
             is_array($entry['relay_next_version']))
        ? $entry['relay_next_version']
        : array();

    $commands = (isset($entry['relay_commands']) &&
                 is_array($entry['relay_commands']))
        ? $entry['relay_commands']
        : array();

    $now = time();

    for ($ch = 0; $ch < strlen($desired); $ch++) {
        if ($desired[$ch] === $reported[$ch]) {
            continue;
        }

        $last = isset($next[$ch]) ? (int)$next[$ch] : 0;

        if ($last < 0 || $last >= 4294967295) {
            return false;
        }

        $version = $last + 1;
        $next[$ch] = $version;

        $commands[$ch] = array(
            'version'    => $version,
            'state'      => (int)$desired[$ch],
            'pending'    => true,
            'created_at' => $now
        );
    }

    $entry['relay_next_version'] = $next;
    $entry['relay_commands'] = $commands;

    return true;
}

function clear_relay_command_shadow(&$entry)
{
    if (!isset($entry['relay_commands']) ||
        !is_array($entry['relay_commands'])) {
        return;
    }

    foreach ($entry['relay_commands'] as $ch => $command) {
        if (is_array($command)) {
            $entry['relay_commands'][$ch]['pending'] = false;
            $entry['relay_commands'][$ch]['cleared_at'] = time();
        }
    }
}

/**
 * ACK و فرمان‌های معوق را روی ورودی وضعیت اعمال می‌کند.
 * آرایهٔ $commandVersions به‌ترتیب کانال‌های رله برگردانده می‌شود.
 */
function apply_relay_commands(
    &$entry,
    $reported,
    $relayCount,
    $ackVersions,
    &$response,
    &$commandVersions
) {
    if (!empty($ackVersions)) {
        if (!isset($entry['relay_commands']) ||
            !is_array($entry['relay_commands'])) {
            $entry['relay_commands'] = array();
        }

        for ($ch = 0; $ch < $relayCount; $ch++) {
            $ackVersion = isset($ackVersions[$ch])
                ? (string)$ackVersions[$ch]
                : '0';

            if ($ackVersion === '0' ||
                !isset($entry['relay_commands'][$ch]) ||
                !is_array($entry['relay_commands'][$ch])) {
                continue;
            }

            $command = $entry['relay_commands'][$ch];

            if (!empty($command['pending']) &&
                isset($command['version']) &&
                (string)$command['version'] === $ackVersion) {
                $entry['relay_commands'][$ch]['pending'] = false;
                $entry['relay_commands'][$ch]['acked_at'] = time();
            }
        }
    }

    $desiredFromCommands = $reported;

    for ($ch = 0; $ch < $relayCount; $ch++) {
        if (!isset($entry['relay_commands'][$ch]) ||
            !is_array($entry['relay_commands'][$ch])) {
            continue;
        }

        $command = $entry['relay_commands'][$ch];

        if (empty($command['pending']) ||
            !isset($command['version']) ||
            !isset($command['state'])) {
            continue;
        }

        $version = (string)$command['version'];
        $state = (string)$command['state'];

        if (!preg_match('/^[1-9][0-9]{0,9}$/', $version) ||
            !preg_match('/^[01]$/', $state)) {
            continue;
        }

        $response[$ch] = $state;
        $commandVersions[$ch] = $version;
        $desiredFromCommands[$ch] = $state;
    }

    return $desiredFromCommands !== $reported
        ? $desiredFromCommands
        : null;
}
