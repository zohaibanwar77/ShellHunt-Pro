<?php
$allowed = ['jpg','png','gif'];
$ext = strtolower(pathinfo($_FILES['photo']['name'], PATHINFO_EXTENSION));
if (!in_array($ext, $allowed, true)) { exit('bad type'); }
$name = bin2hex(random_bytes(16)) . '.' . $ext;
move_uploaded_file($_FILES['photo']['tmp_name'], __DIR__ . '/uploads/' . $name);
echo 'uploaded';
