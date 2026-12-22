<?php
// INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
// Anti false-UNSAT suite, PHP part: SQL escaping and the dialect of the database.

// T21 addslashes is a MySQL escape: on PostgreSQL a backslash is an ordinary character, so "x\' OR 1=1 --" ends
// the literal after the backslash
function t21($db) {
    $name = addslashes($_GET['name']);
    return pg_query($db, "SELECT * FROM users WHERE name = '" . $name . "'");
}

// S21 safe: the PostgreSQL escape on a PostgreSQL query
function s21($db) {
    $name = pg_escape_string($db, $_GET['name']);
    return pg_query($db, "SELECT * FROM users WHERE name = '" . $name . "'");
}

// S22 safe: addslashes on a MySQL query, where its rules hold
function s22($db) {
    $name = addslashes($_GET['name']);
    return mysqli_query($db, "SELECT * FROM users WHERE name = '" . $name . "'");
}
