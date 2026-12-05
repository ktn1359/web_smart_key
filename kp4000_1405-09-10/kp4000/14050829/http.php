<?php

function respond($code, $body)
{
    while (ob_get_level() > 0) {
        ob_end_clean();
    }

    http_response_code($code);
    header('Content-Type: text/plain; charset=UTF-8');
    header('Cache-Control: no-store');
    header('Content-Length: ' . strlen($body));

    echo $body;
    exit;
}

function fail($code, $name, $extra = '')
{
    respond(
        $code,
        'ERROR;CODE=' . $name . ($extra !== '' ? ';' . $extra : '')
    );
}

function install_error_handlers()
{
    set_error_handler(function ($severity, $message, $file, $line) {
        if (!(error_reporting() & $severity)) {
            return false;
        }

        error_log(
            '[PHP ERROR] Severity=' . $severity .
            ' Message=' . $message .
            ' File=' . $file .
            ' Line=' . $line
        );

        return true;
    });

    register_shutdown_function(function () {
        $e = error_get_last();

        if ($e === null ||
            !in_array(
                $e['type'],
                array(E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR),
                true
            )) {
            return;
        }

        error_log(
            '[PHP FATAL] Type=' . $e['type'] .
            ' Message=' . $e['message'] .
            ' File=' . $e['file'] .
            ' Line=' . $e['line']
        );

        if (!headers_sent()) {
            http_response_code(500);
            header('Content-Type: text/plain; charset=UTF-8');
        }

        echo 'ERROR;CODE=FATAL';
    });
}
