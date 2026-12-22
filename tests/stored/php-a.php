<?php
if (isset($_POST['c'])) { $s = $pdo->prepare("INSERT INTO guestbook (comment) VALUES (?)"); $s->execute([$_POST['c']]); }
$r = mysqli_query($c, "SELECT comment FROM guestbook");
while ($row = mysqli_fetch_assoc($r)) { echo "<p>" . $row['comment'] . "</p>"; }
