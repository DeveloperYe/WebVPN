<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit(1);
}

$password = $argv[1] ?? '';
if ($password === '') {
    fwrite(STDERR, "usage: php hash-password.php <password>\n");
    exit(2);
}

$iterations = 310000;
$salt = random_bytes(16);
$hash = hash_pbkdf2('sha256', $password, $salt, $iterations, 32, true);
echo 'pbkdf2_sha256$' . $iterations . '$' . base64_encode($salt) . '$' . base64_encode($hash) . PHP_EOL;
