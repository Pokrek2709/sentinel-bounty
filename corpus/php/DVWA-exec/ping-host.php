<?php
// SYNTHETIC sample — NOT DVWA's actual source file.
// Minimal reproduction of the vulnerable pattern in DVWA
// vulnerabilities/exec/source/low.php (digininja/DVWA @
// 502ac150ce37c20ca6e04cab7c5ca959f315f2d0, main HEAD 2026-11-17):
//   $target = $_REQUEST[ 'ip' ];
//   $cmd = shell_exec( 'ping  -c 4 ' . $target );
// The request value is concatenated into a shell command with no
// escaping, so an attacker can inject shell metacharacters. Wrapped
// here in a named function (the DVWA file is top-level code) so the
// label can pin the function holding the bug.
// CWE-78 (Improper Neutralization of Special Elements used in an OS
// Command). Expected detector: tainted-php-command-execution.

function ping_host() {
    $target = $_REQUEST['ip'];
    $cmd = shell_exec('ping -c 4 ' . $target);
    return $cmd;
}
