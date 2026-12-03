<?php
// SYNTHETIC sample — NOT DVWA's actual source file.
// Minimal reproduction of the vulnerable pattern in DVWA
// vulnerabilities/sqli/source/low.php (digininja/DVWA @
// 502ac150ce37c20ca6e04cab7c5ca959f315f2d0, main HEAD 2026-11-17):
//   $id = $_REQUEST[ 'id' ];
//   $query  = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
//   $result = mysqli_query($GLOBALS["___mysqli_ston"], $query);
// The request value is interpolated into the query with no escaping
// or parameter binding, so an attacker can inject SQL. Wrapped here
// in a named function (the DVWA file is top-level code) so the label
// can pin the function holding the bug.
// CWE-89 (SQL Injection). Expected detector: tainted-php-sql-injection.

function search_users($db) {
    $id = $_REQUEST['id'];
    $query = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
    $result = $db->query($query);
    return $result;
}
