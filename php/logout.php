<?php
declare(strict_types=1);
require __DIR__ . '/core.php';

$_SESSION = [];
if (ini_get('session.use_cookies')) {
    $params = session_get_cookie_params();
    setcookie(session_name(), '', [
        'expires' => time() - 42000,
        'path' => '/',
        'domain' => $params['domain'] ?? '',
        'secure' => qy_https(),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
}
session_destroy();
header('Location: /', true, 303);
exit;
