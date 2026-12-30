<?php
declare(strict_types=1);
require __DIR__ . '/core.php';

$method = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
$error = '';

if ($method === 'POST' && ($_POST['do'] ?? '') === 'login') {
    $tries = qy_throttle_read();
    if (count($tries) >= 8) {
        http_response_code(429);
        $error = '尝试次数过多，请稍后再试。';
    } else {
        $password = (string)($_POST['pw'] ?? '');
        if (qy_check_password($password)) {
            qy_throttle_write([]);
            session_regenerate_id(true);
            $_SESSION['qy_ok'] = true;
            $_SESSION['qy_ua'] = qy_ua_hash();
            $_SESSION['qy_exp'] = time() + QY_SESSION_DAYS * 86400;
            $next = (string)($_SESSION['qy_next'] ?? '');
            unset($_SESSION['qy_next']);
            header('Location: ' . ($next !== '' ? $next : '/'), true, 303);
            exit;
        }
        $tries[] = time();
        qy_throttle_write($tries);
        usleep(350000);
        http_response_code(401);
        $error = '口令不正确。';
    }
}

$logged = qy_logged_in();
if ($logged) {
    qy_touch_session();
}

$directRaw = '';
if ($method === 'GET' || $method === 'HEAD') {
    if (isset($_GET['url']) || isset($_GET['u'])) {
        $candidate = $_GET['url'] ?? $_GET['u'];
        if (is_string($candidate)) {
            $directRaw = trim($candidate);
        }
    } else {
        $queryString = (string)($_SERVER['QUERY_STRING'] ?? '');
        if (preg_match('~^(?:https?://|www\.)~i', $queryString)) {
            // Also accept https://page.yhl.kdns.fr/?https://example.com
            $directRaw = $queryString;
        }
    }
}
if ($directRaw !== '') {
    $dest = qy_direct_redirect_target($directRaw);
    if ($dest === null) {
        qy_fail(400, '这个地址无法打开。');
    }
    if ($logged) {
        header('Location: ' . $dest, true, 303);
        exit;
    }
    $_SESSION['qy_next'] = $dest;
}

if ($logged && $method === 'GET' && isset($_GET['q'])) {
    $query = trim((string)$_GET['q']);
    if ($query === '') {
        header('Location: /', true, 303);
        exit;
    }
    header('Location: ' . qy_proxy_path(qy_search_target($query)), true, 303);
    exit;
}

if (!$logged) {
    qy_page_top('');
    ?>
    <main class="login">
        <div class="brandmark">轻页</div>
        <p class="tag">私人页面</p>
        <form method="post" class="login-form" autocomplete="off">
            <input type="hidden" name="do" value="login">
            <label class="sr-only" for="pw">访问口令</label>
            <input id="pw" name="pw" type="password" placeholder="访问口令" autocomplete="current-password" required autofocus>
            <button class="btn" type="submit">进入</button>
        </form>
        <?php if ($error !== ''): ?><p class="notice"><?= qy_h($error) ?></p><?php endif; ?>
    </main>
    <?php
    qy_page_bottom();
    exit;
}

$links = [
    'Google' => 'https://www.google.com/',
    'YouTube' => 'https://www.youtube.com/',
    '维基百科' => 'https://zh.wikipedia.org/',
    'GitHub' => 'https://github.com/',
];

qy_page_top('');
?>
<header class="bar">
    <a class="mark" href="/">轻页</a>
    <a class="quiet" href="/logout.php">退出</a>
</header>
<main class="home">
    <h1 class="hero">轻页</h1>
    <form class="search" method="get" action="/" autocomplete="off">
        <label class="sr-only" for="q">搜索或输入网址</label>
        <input id="q" name="q" type="text" placeholder="搜索或输入网址" autocomplete="off" autocapitalize="off" spellcheck="false" autofocus>
        <button type="submit" aria-label="打开">→</button>
    </form>
    <nav class="tiles" aria-label="常用">
        <?php foreach ($links as $label => $url): ?>
            <a href="<?= qy_h(qy_proxy_path($url)) ?>"><?= qy_h($label) ?></a>
        <?php endforeach; ?>
    </nav>
</main>
<?php
qy_page_bottom();
