<?php
$name = htmlspecialchars($_POST['name'] ?? '', ENT_QUOTES, 'UTF-8');
$email = filter_var($_POST['email'] ?? '', FILTER_VALIDATE_EMAIL);
if ($email) { mail('owner@example.com', 'Contact', $name); }
echo "Thanks, $name";
