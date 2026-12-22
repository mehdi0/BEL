<?php
$u = $_GET['u'];
ldap_search($c, "dc=x", "(uid=" . $u . ")");   // V90
ldap_search($c, "dc=x", "(uid=" . ldap_escape($u) . ")");   // OK
mail("a@x", "s", "b", "From: " . $u);   // V93
mail("a@x", "s", "b", "From: x", "-f" . $u);   // V88
system("git clone " . escapeshellarg($u));   // V88
system("git clone -- " . escapeshellarg($u));   // OK
putenv("LANG=" . $u);   // OK
putenv($u);   // V454
move_uploaded_file($_FILES['f']['tmp_name'], "up/" . $_FILES['f']['name']);   // V434
$n = basename($_FILES['f']['name']);
move_uploaded_file($_FILES['f']['tmp_name'], "up/" . $n);   // V434
move_uploaded_file($_FILES['f']['tmp_name'], "up/" . $n . ".txt");   // OK
openssl_encrypt("x", "aes-128-ecb", $k);   // V327
