<?php
// INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
require_once 'auth.php';

function delete_user($db, $id) {
    $db->query("DELETE FROM users WHERE id = " . intval($id));
}

// PS4 protected: admin check before the deletion
function remove_account($db) {
    require_admin();
    delete_user($db, $_POST['id']);
}

// P9 missing authorization: same deletion with no check
function purge_account($db) {
    delete_user($db, $_POST['id']);
}

// P10 division by zero
function ratio() {
    $a = (int)$_GET['a'];
    $b = (int)$_GET['b'];
    return $a / $b;
}
