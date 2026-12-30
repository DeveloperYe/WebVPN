<?php
declare(strict_types=1);
require __DIR__ . '/core.php';

$method = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
if (!in_array($method, ['GET', 'HEAD'], true)) {
    http_response_code(405);
    exit;
}

$raw = '';
if (isset($_GET['url']) || isset($_GET['u'])) {
    $candidate = $_GET['url'] ?? $_GET['u'];
    if (is_string($candidate)) {
        $raw = trim($candidate);
    }
} else {
    $uri = (string)($_SERVER['REQUEST_URI'] ?? '');
    if ($uri !== '' && $uri[0] === '/') {
        $candidate = trim(substr($uri, 1));
        if (preg_match('~^(?:https?://|https?:/|//)~i', $candidate)) {
            $raw = $candidate;
        }
    }
}

if ($raw === '') {
    qy_fail(400, '缺少要打开的网址。');
}
$dest = qy_direct_redirect_target($raw);
if ($dest === null) {
    qy_fail(400, '这个地址无法打开。');
}

if (!qy_logged_in()) {
    $_SESSION['qy_next'] = $dest;
    header('Location: https://' . QY_BASE_HOST . '/', true, 302);
    exit;
}
qy_touch_session();
header('Location: ' . $dest, true, 302);
exit;
