<?php
declare(strict_types=1);
require __DIR__ . '/core.php';

const QY_PAGE_PARALLEL_MIN = 196608;
const QY_PAGE_WORKERS = 8;

$method = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
if ($method === 'OPTIONS') {
    if (qy_cors_origin() === null) {
        http_response_code(403);
        exit;
    }
    header('Access-Control-Allow-Methods: GET, HEAD, POST, OPTIONS');
    $requestedHeaders = preg_replace('/[^A-Za-z0-9,\- ]/', '', (string)($_SERVER['HTTP_ACCESS_CONTROL_REQUEST_HEADERS'] ?? ''));
    header('Access-Control-Allow-Headers: ' . ($requestedHeaders !== '' ? $requestedHeaders : 'Range, X-Qy-Range, Content-Type'));
    header('Access-Control-Max-Age: 600');
    http_response_code(204);
    exit;
}

qy_require_login();

if (!in_array($method, ['GET', 'POST', 'HEAD'], true)) {
    qy_fail(405, '不支持这种请求。');
}

$requestHost = rtrim(strtolower((string)preg_replace('/:\d+$/', '', (string)($_SERVER['HTTP_HOST'] ?? ''))), '.');
$isSubdomain = $requestHost !== QY_BASE_HOST && str_ends_with($requestHost, '.' . QY_BASE_HOST);

if ($isSubdomain) {
    $origin = qy_parse_subdomain_host($requestHost);
    if ($origin === null) {
        qy_fail(400, '链接无效。');
    }
    $requestUri = (string)($_SERVER['REQUEST_URI'] ?? '/');
    if ($requestUri === '' || $requestUri[0] !== '/') {
        qy_fail(400, '链接无效。');
    }
    $subPath = strtok($requestUri, '?');
    if ($subPath === '/.qy_page_raw') {
        qy_page_raw();
        exit;
    }
    if ($subPath === '/.qy_worker') {
        qy_worker_page();
        exit;
    }
    if ($subPath === '/public/rewrite.wasm') {
        $wasmFile = __DIR__ . '/qy_rewrite.wasm';
        if (is_file($wasmFile)) {
            header('Content-Type: application/wasm');
            header('Content-Length: ' . filesize($wasmFile));
            header('Cache-Control: private, max-age=3600');
            readfile($wasmFile);
            exit;
        }
        http_response_code(404);
        exit;
    }
    if ($subPath === '/.qy_ws_sse' || $subPath === '/.qy_ws_send') {
        require __DIR__ . '/wsgate.php';
        if ($subPath === '/.qy_ws_sse') {
            qy_ws_sse();
        } else {
            qy_ws_send();
        }
        exit;
    }
    $decoded = $origin['scheme'] . '://' . $origin['host'] . $requestUri;
} else {
    $encoded = (string)($_GET['_p'] ?? '');
    if ($encoded === '') {
        header('Location: /', true, 302);
        exit;
    }
    $decoded = qy_b64u_dec($encoded);
    if ($decoded === null) {
        qy_fail(400, '链接无效。');
    }

    $extra = $_GET;
    unset($extra['_p']);
    if ($extra) {
        $decoded = qy_append_query($decoded, $extra);
    }
}

$target = qy_validate_target($decoded);
if ($target === null) {
    qy_fail(400, '这个地址无法打开。');
}

if (isset($_GET['__qy_dl']) && $method === 'GET') {
    qy_touch_session();
    session_write_close();
    qy_downloader_page((string)$target['host']);
    exit;
}

qy_touch_session();
session_write_close();
@set_time_limit(0);

$result = qy_fetch($target, $method);
$rangeHeader = trim((string)($_SERVER['HTTP_X_QY_RANGE'] ?? ''));
if ($rangeHeader === '') {
    $rangeHeader = trim((string)($_SERVER['HTTP_RANGE'] ?? ''));
}
$isRange = $rangeHeader !== '' && preg_match('/^bytes=\d*-\d*$/', $rangeHeader);
$hops = 0;
while ($isRange && $result['error'] === null && !empty($result['redirect']) && $hops < 5) {
    $next = qy_validate_target((string)$result['redirect']);
    if ($next === null) {
        qy_fail(502, '跳转地址无法访问。');
    }
    $target = $next;
    $result = qy_fetch($target, $method);
    $hops++;
}
if (!empty($result['streamed'])) {
    exit;
}
if ($result['error'] !== null) {
    qy_fail((int)$result['status'], (string)$result['error']);
}

$code = (int)$result['code'];
if ($result['redirect'] !== null) {
    header('Location: ' . qy_proxy_path((string)$result['redirect']), true, $code);
    exit;
}

if ($code === 204 || $code === 304) {
    http_response_code($code);
    exit;
}

$contentType = (string)($result['content_type'] ?? '');
$body = (string)($result['body'] ?? '');
$effective = (string)($result['effective'] ?? $target['url']);
$mime = strtolower(trim(explode(';', $contentType)[0] ?? ''));
if ($mime === '') {
    $mime = 'application/octet-stream';
}

function qy_charset_from_header(string $contentType): string
{
    if (preg_match('/charset\s*=\s*["\']?([A-Za-z0-9._-]+)/i', $contentType, $m)) {
        return $m[1];
    }
    return '';
}

function qy_body_to_utf8(string $body, string $contentType): string
{
    $charset = qy_charset_from_header($contentType);
    if ($charset === '') {
        if (preg_match('/<meta[^>]+charset\s*=\s*["\']?\s*([A-Za-z0-9._-]+)/i', $body, $m)) {
            $charset = $m[1];
        }
    }
    if ($charset !== '' && strcasecmp($charset, 'utf-8') !== 0) {
        $converted = @mb_convert_encoding($body, 'UTF-8', $charset);
        if (is_string($converted)) {
            return $converted;
        }
    }
    if ($charset === '' && !mb_check_encoding($body, 'UTF-8')) {
        $detected = mb_detect_encoding($body, ['GB18030', 'BIG5', 'ISO-8859-1'], true);
        if ($detected) {
            $converted = @mb_convert_encoding($body, 'UTF-8', $detected);
            if (is_string($converted)) {
                return $converted;
            }
        }
    }
    return $body;
}

if ($mime === 'text/html' || $mime === 'application/xhtml+xml') {
    $body = qy_body_to_utf8($body, $contentType);
    $out = qy_rewrite_html($body, $effective);
    if ($code === 200 && $method === 'GET'
        && strtolower((string)($_SERVER['HTTP_SEC_FETCH_MODE'] ?? '')) === 'navigate'
        && strlen($out) >= QY_PAGE_PARALLEL_MIN) {
        $pageId = qy_page_store($out);
        if ($pageId !== null) {
            $loader = qy_page_loader_page($pageId, strlen($out), QY_PAGE_WORKERS);
            http_response_code($code);
            header('Content-Type: text/html; charset=utf-8');
            header('Content-Length: ' . strlen($loader));
            header('Cache-Control: private, no-store');
            echo $loader;
            exit;
        }
    }
    http_response_code($code);
    header('Content-Type: text/html; charset=utf-8');
    header('Content-Length: ' . strlen($out));
    header('Cache-Control: private, no-store');
    if ($method !== 'HEAD') {
        echo $out;
    }
    exit;
}

if ($mime === 'text/css') {
    $body = qy_body_to_utf8($body, $contentType);
    $out = qy_rewrite_css($body, $effective);
    http_response_code($code);
    header('Content-Type: text/css; charset=utf-8');
    header('Content-Length: ' . strlen($out));
    header('Cache-Control: private, no-store');
    if ($method !== 'HEAD') {
        echo $out;
    }
    exit;
}

if (in_array($mime, ['application/javascript', 'text/javascript', 'application/x-javascript'], true)) {
    $body = qy_body_to_utf8($body, $contentType);
    $body = qy_rewrite_js($body, $effective);
    $sourceType = preg_match('~^\s*(?:import\b|export\b)~m', $body) ? 'module' : 'script';
    $body = qy_ast_rewrite($body, $sourceType);
}

$safeType = str_replace(["\r", "\n"], '', $contentType);
if ($safeType === '') {
    $safeType = 'application/octet-stream';
}
http_response_code($code);
header('Content-Type: ' . $safeType);
header('Content-Length: ' . strlen($body));
header('Cache-Control: private, no-store');
if ($method !== 'HEAD') {
    echo $body;
}
exit;

function qy_fetch(array $target, string $method): array
{
    $responseHeaders = [];
    $body = '';
    $tooBig = false;
    $streamed = false;
    $streamDecided = false;

    $ch = curl_init($target['url']);
    if ($ch === false) {
        return ['error' => '无法初始化连接。', 'status' => 500];
    }

    $requestHeaders = [];
    $accept = (string)($_SERVER['HTTP_ACCEPT'] ?? '');
    if ($accept === '') {
        $accept = 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8';
    }
    $requestHeaders[] = 'Accept: ' . str_replace(["\r", "\n"], '', $accept);
    $language = (string)($_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? '');
    if ($language !== '') {
        $requestHeaders[] = 'Accept-Language: ' . str_replace(["\r", "\n"], '', $language);
    }
    $rangeHeader = trim((string)($_SERVER['HTTP_X_QY_RANGE'] ?? ''));
    if ($rangeHeader === '') {
        $rangeHeader = trim((string)($_SERVER['HTTP_RANGE'] ?? ''));
    }
    if ($rangeHeader !== '' && preg_match('/^bytes=\d*-\d*$/', $rangeHeader)) {
        $requestHeaders[] = 'Range: ' . $rangeHeader;
    }
    $requestHeaders[] = 'Expect:';

    $cookieHeader = qy_cookie_header(qy_cookie_load(), $target);
    if ($cookieHeader !== '') {
        $requestHeaders[] = 'Cookie: ' . $cookieHeader;
    }

    $postBody = '';
    if ($method === 'POST') {
        $postBody = (string)file_get_contents('php://input');
        $inputType = (string)($_SERVER['CONTENT_TYPE'] ?? '');
        if (stripos($inputType, 'multipart/form-data') === 0 && $postBody === '' && !empty($_POST)) {
            $postBody = http_build_query($_POST);
            $inputType = 'application/x-www-form-urlencoded';
        }
        if ($inputType !== '') {
            $requestHeaders[] = 'Content-Type: ' . str_replace(["\r", "\n"], '', $inputType);
        }
        $requestHeaders[] = 'Origin: ' . $target['scheme'] . '://' . $target['host'];
    }

    $ua = (string)($_SERVER['HTTP_USER_AGENT'] ?? 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36');

    $options = [
        CURLOPT_RETURNTRANSFER => false,
        CURLOPT_WRITEFUNCTION => static function ($ch, string $chunk) use (&$body, &$tooBig, &$streamed, &$streamDecided, &$responseHeaders, $method): int {
            if (!$streamDecided) {
                $streamDecided = true;
                $metaNow = qy_headers_meta($responseHeaders);
                if (qy_should_stream_meta($metaNow, $method)) {
                    qy_stream_send_headers($metaNow);
                    $streamed = true;
                }
            }
            if ($streamed) {
                echo $chunk;
                if (connection_aborted()) {
                    return 0;
                }
                @flush();
                return strlen($chunk);
            }
            if (strlen($body) + strlen($chunk) > QY_MAX_BODY) {
                $tooBig = true;
                return 0;
            }
            $body .= $chunk;
            return strlen($chunk);
        },
        CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$responseHeaders): int {
            $responseHeaders[] = rtrim($line, "\r\n");
            return strlen($line);
        },
        CURLOPT_TIMEOUT => 0,
        CURLOPT_LOW_SPEED_LIMIT => 256,
        CURLOPT_LOW_SPEED_TIME => 30,
        CURLOPT_CONNECTTIMEOUT => 10,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_IPRESOLVE => CURL_IPRESOLVE_V4,
        CURLOPT_ENCODING => '',
        CURLOPT_USERAGENT => $ua,
        CURLOPT_HTTPHEADER => $requestHeaders,
        CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
    ];

    if (!filter_var($target['host'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $options[CURLOPT_RESOLVE] = [$target['host'] . ':' . $target['port'] . ':' . $target['ip']];
    }
    if ($method === 'POST') {
        $options[CURLOPT_POST] = true;
        $options[CURLOPT_POSTFIELDS] = $postBody;
    } elseif ($method === 'HEAD') {
        $options[CURLOPT_NOBODY] = true;
    }

    curl_setopt_array($ch, $options);
    $ok = curl_exec($ch);
    $errno = curl_errno($ch);
    $info = curl_getinfo($ch);
    curl_close($ch);

    $code = (int)($info['http_code'] ?? 0);
    $meta = qy_headers_meta($responseHeaders);
    if ($streamed) {
        if ($meta['set_cookies']) {
            qy_cookie_update($meta['set_cookies'], $target);
        }
        return ['streamed' => true, 'error' => null, 'redirect' => null, 'code' => $code];
    }

    if ($tooBig || $errno === 23) {
        return ['error' => '页面内容太大，暂时打不开。', 'status' => 413];
    }
    if ($ok === false || $errno !== 0) {
        if ($errno === 28) {
            return ['error' => '连接超时。', 'status' => 504];
        }
        return ['error' => '页面暂时无法访问。', 'status' => 502];
    }

    $contentType = $meta['content_type'];
    $location = $meta['location'];
    $setCookies = $meta['set_cookies'];
    if ($setCookies) {
        qy_cookie_update($setCookies, $target);
    }

    if ($code >= 300 && $code < 400 && $location !== '') {
        $next = qy_url_join($target['url'], $location);
        if (qy_validate_target($next) === null) {
            return ['error' => '跳转地址无法访问。', 'status' => 502];
        }
        return ['code' => $code, 'redirect' => $next];
    }

    return [
        'code' => $code ?: 200,
        'content_type' => $contentType,
        'body' => $body,
        'effective' => (string)($info['url'] ?? $target['url']),
        'error' => null,
        'redirect' => null,
    ];
}

function qy_headers_meta(array $lines): array
{
    $meta = [
        'code' => 0,
        'content_type' => '',
        'location' => '',
        'set_cookies' => [],
        'content_length' => null,
        'content_disposition' => '',
        'content_encoding' => '',
        'content_range' => '',
        'accept_ranges' => '',
    ];
    foreach ($lines as $line) {
        if ($line === '') {
            continue;
        }
        if (preg_match('~^HTTP/\S+\s+(\d{3})\b~i', $line, $m)) {
            $meta['code'] = (int)$m[1];
            continue;
        }
        $colon = strpos($line, ':');
        if ($colon === false) {
            continue;
        }
        $name = strtolower(trim(substr($line, 0, $colon)));
        $value = trim(substr($line, $colon + 1));
        if ($name === 'content-type') {
            $meta['content_type'] = $value;
        } elseif ($name === 'location') {
            $meta['location'] = $value;
        } elseif ($name === 'set-cookie') {
            $meta['set_cookies'][] = $value;
        } elseif ($name === 'content-length' && ctype_digit($value)) {
            $meta['content_length'] = (int)$value;
        } elseif ($name === 'content-disposition') {
            $meta['content_disposition'] = $value;
        } elseif ($name === 'content-encoding') {
            $meta['content_encoding'] = $value;
        } elseif ($name === 'content-range') {
            $meta['content_range'] = $value;
        } elseif ($name === 'accept-ranges') {
            $meta['accept_ranges'] = $value;
        }
    }
    return $meta;
}

function qy_should_stream_meta(array $meta, string $method): bool
{
    if ($method === 'HEAD') {
        return false;
    }
    $code = (int)($meta['code'] ?? 0);
    if ($code < 200 || $code >= 300) {
        return false;
    }
    $mime = strtolower(trim(explode(';', (string)$meta['content_type'])[0] ?? ''));
    if (in_array($mime, ['text/html', 'application/xhtml+xml', 'text/css'], true)) {
        return false;
    }
    if (str_contains($mime, 'javascript')) {
        return false;
    }
    return true;
}

function qy_stream_send_headers(array $meta): void
{
    while (ob_get_level() > 0) {
        @ob_end_clean();
    }
    http_response_code((int)$meta['code'] ?: 200);
    $safeType = str_replace(["\r", "\n"], '', (string)($meta['content_type'] ?? ''));
    if ($safeType === '') {
        $safeType = 'application/octet-stream';
    }
    header('Content-Type: ' . $safeType);
    $encoding = strtolower(trim((string)($meta['content_encoding'] ?? '')));
    if ($meta['content_length'] !== null && $encoding === '') {
        header('Content-Length: ' . (int)$meta['content_length']);
    }
    $disposition = str_replace(["\r", "\n"], '', (string)($meta['content_disposition'] ?? ''));
    if ($disposition !== '') {
        header('Content-Disposition: ' . $disposition);
    }
    $contentRange = str_replace(["\r", "\n"], '', (string)($meta['content_range'] ?? ''));
    if ($contentRange !== '') {
        header('Content-Range: ' . $contentRange);
    }
    $acceptRanges = str_replace(["\r", "\n"], '', (string)($meta['accept_ranges'] ?? ''));
    if ($acceptRanges !== '') {
        header('Accept-Ranges: ' . $acceptRanges);
    }
    header('Cache-Control: private, no-store');
    header('X-Accel-Buffering: no');
}

function qy_page_store(string $html): ?string
{
    $dir = QY_DATA_DIR . '/pages';
    if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
        return null;
    }
    $id = bin2hex(random_bytes(16));
    $file = $dir . '/' . $id . '.html';
    $tmp = $file . '.tmp';
    if (@file_put_contents($tmp, $html, LOCK_EX) === false) {
        return null;
    }
    if (!@rename($tmp, $file)) {
        @unlink($tmp);
        return null;
    }
    if (mt_rand(1, 25) === 1) {
        foreach (glob($dir . '/*.html') ?: [] as $old) {
            if (time() - (int)@filemtime($old) > 600) {
                @unlink($old);
            }
        }
    }
    return $id;
}

function qy_page_raw(): void
{
    $id = (string)($_GET['id'] ?? '');
    if (!preg_match('/^[a-f0-9]{32}$/', $id)) {
        qy_fail(400, '页面缓存参数无效。');
    }
    $file = QY_DATA_DIR . '/pages/' . $id . '.html';
    if (!is_file($file)) {
        qy_fail(404, '页面缓存已过期，请刷新重试。');
    }
    $size = (int)filesize($file);
    if ($size <= 0) {
        qy_fail(404, '页面缓存为空。');
    }
    $partial = isset($_GET['start']) || isset($_GET['end']);
    if ($partial) {
        $startRaw = (string)($_GET['start'] ?? '');
        $endRaw = (string)($_GET['end'] ?? '');
        if (!preg_match('/^\d+$/', $startRaw) || !preg_match('/^\d+$/', $endRaw)) {
            qy_fail(416, '分段参数无效。');
        }
        $start = (int)$startRaw;
        $end = (int)$endRaw;
        if ($start < 0 || $start >= $size) {
            http_response_code(416);
            header('Content-Range: bytes */' . $size);
            exit;
        }
        $end = min($end, $size - 1);
        if ($end < $start) {
            http_response_code(416);
            header('Content-Range: bytes */' . $size);
            exit;
        }
    } else {
        $start = 0;
        $end = $size - 1;
    }
    $length = $end - $start + 1;
    qy_touch_session();
    session_write_close();
    http_response_code($partial ? 206 : 200);
    header('Content-Type: text/html; charset=utf-8');
    header('Content-Length: ' . $length);
    header('Accept-Ranges: bytes');
    header('Cache-Control: private, no-store');
    if ($partial) {
        header('Content-Range: bytes ' . $start . '-' . $end . '/' . $size);
    }
    if (strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET')) !== 'HEAD') {
        $fp = @fopen($file, 'rb');
        if ($fp) {
            fseek($fp, $start);
            echo (string)fread($fp, $length);
            fclose($fp);
        }
    }
    exit;
}

function qy_page_loader_page(string $id, int $total, int $workers): string
{
    $template = <<<'HTML'
<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>正在加载…</title>
<style>
html,body{margin:0;min-height:100%;background:#f4f7f2;color:#22362a;font:16px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif}
.qy-load{max-width:560px;margin:16vh auto 0;padding:0 24px}
.qy-kicker{font-size:12px;letter-spacing:.12em;color:#738277;margin:0 0 4px}
.qy-load h1{font-size:25px;margin:0 0 20px}
.qy-load progress{width:100%;height:12px;accent-color:#348a59}
.qy-load p{margin:12px 0 0;color:#5d7164;font-size:14px;font-variant-numeric:tabular-nums}
</style></head>
<body><main class="qy-load">
<p class="qy-kicker">轻页 · 多连接加载</p>
<h1>正在并发加载页面</h1>
<progress id="qy-bar" max="__TOTAL__" value="0"></progress>
<p id="qy-stat">准备连接…</p>
</main>
<script>
(function(){
  var pageId = __ID__, total = __TOTAL__, workerCount = __WORKERS__;
  var stat = document.getElementById('qy-stat');
  var bar = document.getElementById('qy-bar');
  var frames = [], pending = new Map(), seq = 0;
  window.addEventListener('message', function(e){
    var d = e.data || {};
    if (d.qy !== 'fetch-result') return;
    var p = pending.get(d.id);
    if (!p) return;
    pending.delete(d.id);
    if (d.ok) p.resolve(d); else p.reject(new Error(d.error || 'worker error'));
  });
  function fmt(n) {
    if (!isFinite(n)) return '?';
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1048576).toFixed(1) + ' MB';
  }
  function makeFrame(i) {
    return new Promise(function(resolve, reject){
      var f = document.createElement('iframe');
      f.style.display = 'none';
      f.tabIndex = -1;
      f.setAttribute('aria-hidden', 'true');
      var hp = location.hostname.split('.');
      var tok = hp.shift() || '';
      var suffix = hp.join('.');
      f.src = 'https://' + tok + '-' + i + '.' + suffix + '/.qy_worker';
      var timer = setTimeout(function(){
        window.removeEventListener('message', onReady);
        reject(new Error('worker iframe timeout'));
      }, 15000);
      function onReady(e) {
        if (e.source === f.contentWindow && e.data && e.data.qy === 'worker-ready') {
          clearTimeout(timer);
          window.removeEventListener('message', onReady);
          resolve(f);
        }
      }
      window.addEventListener('message', onReady);
      document.body.appendChild(f);
    });
  }
  function ask(frame, kind, payload, timeoutMs) {
    return new Promise(function(resolve, reject){
      var id = 'q' + (++seq);
      var timer = setTimeout(function(){
        pending.delete(id);
        reject(new Error('分段请求超时'));
      }, timeoutMs);
      pending.set(id, {
        resolve: function(v){ clearTimeout(timer); resolve(v); },
        reject: function(e){ clearTimeout(timer); reject(e); }
      });
      frame.contentWindow.postMessage(Object.assign({qy: kind, id: id}, payload), '*');
    });
  }
  function collectResources(doc) {
    var host = location.hostname;
    var suffix = host.split('.').slice(1).join('.');
    var baseEl = doc.querySelector('base[href]');
    var baseUrl = baseEl ? new URL(baseEl.getAttribute('href'), location.href).href : location.href;
    var out = [], seen = {};
    var nodes = doc.querySelectorAll('script[src],link[href]');
    for (var i = 0; i < nodes.length && out.length < 24; i++) {
      var n = nodes[i], attr = 'src', raw = '';
      if (n.tagName === 'SCRIPT') {
        var t = (n.getAttribute('type') || '').trim().toLowerCase();
        if (t === 'module' || (t && t !== 'text/javascript' && t !== 'application/javascript' && t !== 'text/ecmascript' && t !== 'application/ecmascript')) continue;
        raw = n.getAttribute('src');
      } else {
        var rel = (' ' + (n.getAttribute('rel') || '').toLowerCase() + ' ').replace(/\s+/g, ' ');
        if (rel.indexOf(' stylesheet ') < 0) continue;
        attr = 'href';
        raw = n.getAttribute('href');
      }
      if (!raw) continue;
      var u, p;
      try { u = new URL(raw, baseUrl).href; p = new URL(u); } catch (e) { continue; }
      if (p.protocol !== 'https:' || !(p.hostname === host || p.hostname.endsWith('.' + suffix))) continue;
      if (seen[u]) continue;
      seen[u] = 1;
      out.push({el: n, attr: attr, url: u});
    }
    return out;
  }
  async function prefetchResources(doc, frames) {
    var items = collectResources(doc);
    if (!items.length) return;
    stat.textContent = '页面已收到，正在并行预取 ' + items.length + ' 个脚本/样式…';
    var next = 0;
    async function worker(idx) {
      while (true) {
        var i = next++;
        if (i >= items.length) return;
        var it = items[i];
        try {
          var d = await ask(frames[idx], 'fetch-url', {url: it.url}, 25000);
          if (d.status !== 200 || !(d.buf instanceof ArrayBuffer)) continue;
          var blob = new Blob([d.buf], {type: d.contentType || 'application/octet-stream'});
          it.el.setAttribute(it.attr, URL.createObjectURL(blob));
        } catch (e) {}
      }
    }
    await Promise.all(frames.map(function(f, i){ return worker(i); }));
  }
  function loadFallback(reason) {
    try { frames.forEach(function(f){ f.remove(); }); frames = []; pending.clear(); } catch(e) {}
    stat.textContent = '并发加载不可用，改用单连接…' + (reason ? '（' + ((reason && reason.message) || reason) + '）' : '');
    fetch('/.qy_page_raw?id=' + encodeURIComponent(pageId), {credentials: 'include', cache: 'no-store'})
      .then(function(r){ if (!r.ok) throw new Error('HTTP ' + r.status); return r.arrayBuffer(); })
      .then(function(buf){
        var html = new TextDecoder('utf-8').decode(buf);
        document.open(); document.write(html); document.close();
      })
      .catch(function(e){ stat.textContent = '加载失败：' + ((e && e.message) || e) + '（刷新重试）'; });
  }
  async function go() {
    try {
      frames = await Promise.all(Array.from({length: workerCount}, function(_, i){ return makeFrame(i); }));
    } catch (e) { loadFallback(e); return; }
    var chunk = Math.min(1024 * 1024, Math.max(32768, Math.ceil(total / (workerCount * 4))));
    var next = 0, got = 0, t0 = performance.now();
    var data = new Uint8Array(total);
    function paint() {
      bar.value = got;
      var sec = Math.max(0.001, (performance.now() - t0) / 1000);
      stat.textContent = '已接收 ' + fmt(got) + ' / ' + fmt(total) + ' · ' + fmt(got / sec) + '/s';
    }
    async function worker(idx) {
      while (true) {
        var s = next; next += chunk;
        if (s >= total) return;
        var e = Math.min(total - 1, s + chunk - 1);
        var d = await ask(frames[idx], 'fetch-range', {
          url: '/.qy_page_raw?id=' + encodeURIComponent(pageId) + '&start=' + s + '&end=' + e,
          start: s, end: e
        }, 120000);
        if (d.status !== 206) throw new Error('HTTP ' + d.status);
        if ((d.contentRange || '') !== 'bytes ' + s + '-' + e + '/' + total) {
          throw new Error('Content-Range 不对: ' + (d.contentRange || ''));
        }
        if (!(d.buf instanceof ArrayBuffer)) throw new Error('没有收到页面数据');
        var u = new Uint8Array(d.buf);
        if (u.length !== e - s + 1) throw new Error('分段长度不对');
        data.set(u, s);
        got += u.length;
        paint();
      }
    }
    try {
      await Promise.all(Array.from({length: workerCount}, function(_, i){ return worker(i); }));
    } catch (e) { loadFallback(e); return; }
    var html = new TextDecoder('utf-8').decode(data);
    var parsed = new DOMParser().parseFromString(html, 'text/html');
    try { await prefetchResources(parsed, frames); } catch (e) {}
    frames.forEach(function(f){ f.remove(); });
    frames = []; pending.clear();
    var out = '<!DOCTYPE html>\n' + parsed.documentElement.outerHTML;
    document.open(); document.write(out); document.close();
  }
  go();
})();
</script></body></html>
HTML;
    return str_replace(
        ['__ID__', '__TOTAL__', '__WORKERS__'],
        [json_encode($id), (string)$total, (string)$workers],
        $template
    );
}

function qy_downloader_page(string $targetHost): void
{
    header('Content-Type: text/html; charset=utf-8');
    http_response_code(200);
    qy_page_top('并发下载');
    $hostSafe = qy_h($targetHost);
    ?>
<style>
.dlwrap{max-width:760px;margin:8vh auto 0;padding:0 22px 60px}
.dlcard{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:26px 28px;box-shadow:0 12px 40px rgba(28,50,37,.06)}
.dlkicker{margin:0 0 4px;color:var(--muted);font-size:12px;letter-spacing:.12em}
.dlcard h1{margin:0 0 10px;font-size:26px}
.dltarget{margin:0 0 14px;color:var(--muted);font-size:13px;word-break:break-all}
.dlnote{margin:0 0 20px;color:var(--muted);font-size:13px}
.dlrow{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:18px}
.dlrow select{padding:9px 10px;border:1px solid var(--line);border-radius:9px;background:#fcfdfb;color:var(--ink);font:inherit}
.dlcard progress{width:100%;height:12px;accent-color:var(--accent);margin:0 0 10px}
.dlstat{min-height:24px;margin:0 0 12px;font-variant-numeric:tabular-nums;color:var(--ink);font-size:14px}
.dlfallback{margin:0;color:var(--muted);font-size:13px}
</style>
<header class="bar">
    <a class="mark" href="https://<?= qy_h(QY_BASE_HOST) ?>/">轻页</a>
</header>
<main class="dlwrap">
    <section class="dlcard">
        <p class="dlkicker">轻页下载</p>
        <h1>多连接下载</h1>
        <p class="dltarget">目标：<code><?= $hostSafe ?></code></p>
        <p class="dlnote">用多个 Range 请求并行下载同一个文件，再写入本地文件。支持 Chrome / Edge 的文件系统接口；其他浏览器请直接下载。</p>
        <div class="dlrow">
            <label for="workers">并发连接</label>
            <select id="workers">
                <option value="2">2</option>
                <option value="4">4</option>
                <option value="6">6</option>
                <option value="8" selected>8</option>
            </select>
            <button id="start" class="btn" type="button">选择保存位置并开始</button>
        </div>
        <progress id="bar" value="0" max="100"></progress>
        <p id="stat" class="dlstat">等待开始</p>
        <p class="dlfallback"><a id="single" href="#">直接单连接下载</a></p>
    </section>
</main>
<script>
(function(){
  var clean = new URL(location.href);
  clean.searchParams.delete('__qy_dl');
  var url = clean.href;
  var single = document.getElementById('single');
  if (single) single.href = url;
  var startBtn = document.getElementById('start');
  var stat = document.getElementById('stat');
  var bar = document.getElementById('bar');
  var workersSel = document.getElementById('workers');
  var picker = window.showSaveFilePicker ? window.showSaveFilePicker.bind(window) : null;
  var hostParts = location.hostname.split('.');
  var tokenLabel = hostParts.shift() || '';
  var baseSuffix = hostParts.join('.');
  var frameSeq = 0;
  var pendingFrames = new Map();
  window.addEventListener('message', function(e){
    var d = e.data || {};
    if (d.qy !== 'fetch-result') return;
    var p = pendingFrames.get(d.id);
    if (!p) return;
    pendingFrames.delete(d.id);
    if (d.ok) p.resolve(d);
    else p.reject(new Error(d.error || 'worker error'));
  });
  function makeWorkerFrame(idx) {
    return new Promise(function(resolve, reject){
      var f = document.createElement('iframe');
      f.style.display = 'none';
      f.src = 'https://' + tokenLabel + '-' + idx + '.' + baseSuffix + '/.qy_worker';
      var timer = setTimeout(function(){
        window.removeEventListener('message', onReady);
        reject(new Error('worker iframe timeout'));
      }, 15000);
      function onReady(e) {
        if (e.source === f.contentWindow && e.data && e.data.qy === 'worker-ready') {
          clearTimeout(timer);
          window.removeEventListener('message', onReady);
          resolve(f);
        }
      }
      window.addEventListener('message', onReady);
      document.body.appendChild(f);
    });
  }
  function askFrame(frame, payload, timeoutMs) {
    return new Promise(function(resolve, reject){
      var id = 'q' + (++frameSeq);
      var timer = setTimeout(function(){
        pendingFrames.delete(id);
        reject(new Error('分段请求超时'));
      }, timeoutMs);
      pendingFrames.set(id, {
        resolve: function(v){ clearTimeout(timer); resolve(v); },
        reject: function(e){ clearTimeout(timer); reject(e); }
      });
      frame.contentWindow.postMessage(Object.assign({qy: 'fetch-range', id: id}, payload), '*');
    });
  }

  function fmt(n) {
    if (!isFinite(n)) return '?';
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + ' MB';
    return (n / 1024 / 1024 / 1024).toFixed(2) + ' GB';
  }
  function guessName() {
    try {
      var p = decodeURIComponent(clean.pathname.split('/').filter(Boolean).pop() || 'download.bin');
      p = p.replace(/[\\/:*?"<>|\x00-\x1f]/g, '_').slice(0, 180);
      return p || 'download.bin';
    } catch (e) { return 'download.bin'; }
  }
  async function getMeta() {
    var res = await fetch(url, {
      headers: {'X-Qy-Range': 'bytes=0-0'},
      credentials: 'include',
      cache: 'no-store'
    });
    if (res.status !== 206) {
      try { if (res.body) res.body.cancel(); } catch (e) {}
      throw new Error('分段请求得到 HTTP ' + res.status);
    }
    var cr = res.headers.get('Content-Range') || '';
    var m = cr.match(/^bytes 0-0\/(\d+)$/);
    try { if (res.body) res.body.cancel(); } catch (e) {}
    if (!m) throw new Error('没有拿到文件大小: ' + cr);
    return Number(m[1]);
  }
  function setStat(text) { stat.textContent = text; }

  startBtn.addEventListener('click', async function(){
    if (!picker) {
      setStat('当前浏览器不支持文件系统接口，请用“直接单连接下载”。');
      return;
    }
    var handle;
    try {
      handle = await picker({suggestedName: guessName()});
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      setStat('选择保存位置失败：' + ((e && e.message) || e));
      return;
    }
    startBtn.disabled = true;
    var writable = null;
    var frames = [];
    try {
      setStat('正在确认文件大小…');
      var total = await getMeta();
      if (!Number.isFinite(total) || total <= 0) throw new Error('文件大小无效');
      var n = parseInt(workersSel.value, 10) || 8;
      var chunkSize = Math.min(4 * 1024 * 1024, Math.max(32768, Math.ceil(total / (n * 4))));
      var next = 0, got = 0, t0 = performance.now(), lastPaint = 0;
      writable = await handle.createWritable();
      bar.max = total;
      bar.value = 0;
      function paint(force) {
        var now = performance.now();
        if (!force && now - lastPaint < 250) return;
        lastPaint = now;
        bar.value = got;
        var sec = Math.max(0.001, (now - t0) / 1000);
        var speed = got / sec;
        var pct = (got / total * 100).toFixed(1);
        var eta = speed > 0 ? (total - got) / speed : Infinity;
        setStat(fmt(got) + ' / ' + fmt(total) + ' · ' + pct + '% · ' + fmt(speed) + '/s · 剩余 ' + (isFinite(eta) ? Math.ceil(eta) + ' 秒' : '…'));
      }
      setStat('正在启动 ' + n + ' 个并发通道…');
      frames = await Promise.all(Array.from({length: n}, function(_, i) { return makeWorkerFrame(i); }));

      async function worker(idx) {
        while (true) {
          var s = next; next += chunkSize;
          if (s >= total) return;
          var e = Math.min(total - 1, s + chunkSize - 1);
          var d = await askFrame(frames[idx], {
            url: clean.pathname + clean.search, start: s, end: e
          }, 300000);
          if (d.status !== 206) throw new Error('HTTP ' + d.status + '（Range ' + s + '-' + e + '）');
          var cr = d.contentRange || '';
          if (cr !== 'bytes ' + s + '-' + e + '/' + total) {
            throw new Error('Content-Range 不对: ' + cr);
          }
          if (!(d.buf instanceof ArrayBuffer)) throw new Error('worker 未返回数据');
          var buf = new Uint8Array(d.buf);
          if (buf.length !== e - s + 1) throw new Error('数据不完整: ' + buf.length + '/' + (e - s + 1));
          got += buf.length;
          paint(false);
          await writable.write({type: 'write', data: buf, position: s});
        }
      }
      setStat('开始下载，' + n + ' 个连接…');
      await Promise.all(Array.from({length: n}, function(_, i) { return worker(i); }));
      await writable.truncate(total);
      await writable.close();
      writable = null;
      frames.forEach(function(f) { f.remove(); });
      frames = [];
      got = total;
      paint(true);
      setStat('完成：' + fmt(got) + ' 已保存到本地文件。');
    } catch (err) {
      try { frames.forEach(function(f) { f.remove(); }); frames = []; } catch (e) {}
      try { pendingFrames.clear(); } catch (e) {}
      try { if (writable) await writable.abort(); } catch (e) {}
      startBtn.disabled = false;
      setStat('失败：' + ((err && err.message) || err));
    }
  });
})();
</script>
    <?php
    qy_page_bottom();
    exit;
}

function qy_worker_page(): void
{
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: private, no-store');
    echo <<<'HTML'
<!doctype html><html><head><meta charset="utf-8"><title>qy worker</title></head><body><script>
(function(){
  window.addEventListener('message', function(e){
    var d = e.data || {};
    if (d.qy === 'fetch-url') {
      fetch(d.url, {credentials: 'include', cache: 'no-store'}).then(async function(res){
        var buf = await res.arrayBuffer();
        parent.postMessage({
          qy: 'fetch-result', id: d.id, ok: res.ok, status: res.status,
          contentType: res.headers.get('content-type') || '', buf: buf
        }, '*', [buf]);
      }).catch(function(err){
        parent.postMessage({qy: 'fetch-result', id: d.id, ok: false,
          error: String((err && err.message) || err)}, '*');
      });
      return;
    }
    if (d.qy !== 'fetch-range') return;
    fetch(d.url, {
      credentials: 'include',
      cache: 'no-store',
      headers: {'X-Qy-Range': 'bytes=' + d.start + '-' + d.end}
    }).then(async function(res){
      if (res.status !== 206) throw new Error('HTTP ' + res.status);
      var buf = await res.arrayBuffer();
      parent.postMessage({
        qy: 'fetch-result', id: d.id, ok: true, status: res.status,
        contentRange: res.headers.get('Content-Range') || '', buf: buf
      }, '*', [buf]);
    }).catch(function(err){
      parent.postMessage({qy: 'fetch-result', id: d.id, ok: false,
        error: String((err && err.message) || err)}, '*');
    });
  });
  parent.postMessage({qy: 'worker-ready'}, '*');
})();
</script></body></html>
HTML;
    exit;
}

function qy_cookie_file(): string
{
    return QY_DATA_DIR . '/cookies_' . substr(hash('sha256', (string)session_id()), 0, 24) . '.json';
}

function qy_cookie_load(): array
{
    $file = qy_cookie_file();
    if (!is_file($file)) {
        return [];
    }
    $fp = @fopen($file, 'rb');
    if (!$fp) {
        return [];
    }
    @flock($fp, LOCK_SH);
    $raw = stream_get_contents($fp);
    @flock($fp, LOCK_UN);
    fclose($fp);
    $data = json_decode((string)$raw, true);
    return is_array($data) ? $data : [];
}

function qy_cookie_default_path(string $path): string
{
    if ($path === '' || $path[0] !== '/') {
        return '/';
    }
    $pos = strrpos($path, '/');
    if ($pos === false || $pos === 0) {
        return '/';
    }
    return substr($path, 0, $pos);
}

function qy_cookie_path_matches(string $requestPath, string $cookiePath): bool
{
    if ($requestPath === '') {
        $requestPath = '/';
    }
    if ($cookiePath === '' || $cookiePath === '/') {
        return true;
    }
    if (strncmp($requestPath, $cookiePath, strlen($cookiePath)) !== 0) {
        return false;
    }
    if (strlen($requestPath) === strlen($cookiePath)) {
        return true;
    }
    if (substr($cookiePath, -1) === '/') {
        return true;
    }
    return $requestPath[strlen($cookiePath)] === '/';
}

function qy_cookie_header(array $store, array $target): string
{
    $host = strtolower($target['host']);
    $path = (string)(parse_url($target['url'], PHP_URL_PATH) ?: '/');
    $secure = $target['scheme'] === 'https';
    $now = time();
    $pairs = [];
    foreach ($store as $cookie) {
        if (!is_array($cookie)) {
            continue;
        }
        $domain = strtolower((string)($cookie['domain'] ?? ''));
        if ($domain === '') {
            continue;
        }
        if (!empty($cookie['host_only'])) {
            if ($host !== $domain) {
                continue;
            }
        } elseif ($host !== $domain && !str_ends_with($host, '.' . $domain)) {
            continue;
        }
        if (!qy_cookie_path_matches($path, (string)($cookie['path'] ?? '/'))) {
            continue;
        }
        if (!empty($cookie['secure']) && !$secure) {
            continue;
        }
        $expires = (int)($cookie['expires'] ?? 0);
        if ($expires !== 0 && $expires <= $now) {
            continue;
        }
        $pairs[] = $cookie['name'] . '=' . $cookie['value'];
    }
    return implode('; ', $pairs);
}

function qy_cookie_update(array $setCookieValues, array $target): void
{
    if (!$setCookieValues) {
        return;
    }
    $file = qy_cookie_file();
    $fp = @fopen($file, 'c+');
    if (!$fp) {
        return;
    }
    @chmod($file, 0600);
    @flock($fp, LOCK_EX);
    $raw = stream_get_contents($fp);
    $store = json_decode((string)$raw, true);
    if (!is_array($store)) {
        $store = [];
    }

    $now = time();
    $clean = [];
    foreach ($store as $cookie) {
        if (!is_array($cookie)) {
            continue;
        }
        $expires = (int)($cookie['expires'] ?? 0);
        if ($expires !== 0 && $expires <= $now) {
            continue;
        }
        $clean[] = $cookie;
    }
    $store = $clean;

    $host = strtolower($target['host']);
    $requestPath = (string)(parse_url($target['url'], PHP_URL_PATH) ?: '/');

    foreach ($setCookieValues as $line) {
        $parts = explode(';', (string)$line);
        $first = array_shift($parts);
        $eq = strpos((string)$first, '=');
        if ($eq === false) {
            continue;
        }
        $name = trim(substr((string)$first, 0, $eq));
        $value = trim(substr((string)$first, $eq + 1));
        if ($name === '') {
            continue;
        }
        $name = str_replace(["\r", "\n", ';'], '', $name);
        $value = str_replace(["\r", "\n"], '', $value);

        $domain = $host;
        $hostOnly = true;
        $path = qy_cookie_default_path($requestPath);
        $expires = 0;
        $secure = false;
        foreach ($parts as $attr) {
            $kv = explode('=', $attr, 2);
            $key = strtolower(trim($kv[0]));
            $val = isset($kv[1]) ? trim($kv[1]) : '';
            if ($key === 'domain' && $val !== '') {
                $candidate = strtolower(ltrim(trim($val), '.'));
                if ($candidate !== '') {
                    $domain = $candidate;
                    $hostOnly = false;
                }
            } elseif ($key === 'path' && $val !== '') {
                $path = $val;
            } elseif ($key === 'max-age' && is_numeric($val)) {
                $expires = time() + (int)$val;
            } elseif ($key === 'expires' && $val !== '') {
                $ts = strtotime($val);
                if ($ts !== false) {
                    $expires = $ts;
                }
            } elseif ($key === 'secure') {
                $secure = true;
            }
        }

        if ($host !== $domain && !str_ends_with($host, '.' . $domain)) {
            continue;
        }

        $filtered = [];
        foreach ($store as $cookie) {
            if (!is_array($cookie)) {
                continue;
            }
            if (($cookie['name'] ?? '') === $name
                && strtolower((string)($cookie['domain'] ?? '')) === $domain
                && (string)($cookie['path'] ?? '/') === $path) {
                continue;
            }
            $filtered[] = $cookie;
        }
        $store = $filtered;

        if ($expires !== 0 && $expires <= time()) {
            continue;
        }
        $store[] = [
            'name' => $name,
            'value' => $value,
            'domain' => $domain,
            'path' => $path,
            'expires' => $expires,
            'secure' => $secure,
            'host_only' => $hostOnly,
        ];
    }

    rewind($fp);
    ftruncate($fp, 0);
    fwrite($fp, json_encode($store, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    fflush($fp);
    @flock($fp, LOCK_UN);
    fclose($fp);
}
