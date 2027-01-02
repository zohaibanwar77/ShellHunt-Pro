<?php
$stmt = $pdo->prepare('SELECT id, title FROM posts WHERE id = ?');
$stmt->execute([$_GET['id']]);
$row = $stmt->fetch();
echo htmlspecialchars($row['title'], ENT_QUOTES, 'UTF-8');
