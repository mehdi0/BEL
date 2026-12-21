<?php
// INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
$db = new mysqli("localhost", "app", getenv("DB_PASS"), "app");
$action = $_GET['action'] ?? '';

// P1 SQL injection
if ($action === 'user') {
    $id = $_GET['id'];
    $res = $db->query("SELECT * FROM users WHERE id = " . $id);
    echo json_encode($res->fetch_all());
}

// PS1 safe: prepared statement
if ($action === 'user2') {
    $stmt = $db->prepare("SELECT * FROM users WHERE id = ?");
    $stmt->bind_param("i", $_GET['id']);
    $stmt->execute();
}

// P2 reflected XSS
if ($action === 'hello') {
    echo "<h1>Hello " . $_GET['name'] . "</h1>";
}

// PS2 safe: escaped output
if ($action === 'hello2') {
    echo "<h1>Hello " . htmlspecialchars($_GET['name'], ENT_QUOTES) . "</h1>";
}

// P3 command injection
if ($action === 'ping') {
    system("ping -c 1 " . $_POST['host']);
}

// PS3 safe: escaped shell argument
if ($action === 'ping2') {
    system("ping -c 1 " . escapeshellarg($_POST['host']));
}

// P4 local file inclusion
if ($action === 'page') {
    include("pages/" . $_GET['page']);
}

// P5 code injection
if ($action === 'calc') {
    eval('return ' . $_GET['expr'] . ';');
}

// P6 unsafe deserialization
if ($action === 'prefs') {
    $prefs = unserialize($_COOKIE['prefs']);
}

// P7 open redirect
if ($action === 'go') {
    header("Location: " . $_GET['next']);
}

// P8 SSRF
if ($action === 'preview') {
    echo file_get_contents($_GET['url']);
}
