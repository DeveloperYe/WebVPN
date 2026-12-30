<?php
declare(strict_types=1);
require __DIR__ . '/core.php';

qy_require_login();

$method = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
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

qy_touch_session();
session_write_close();
@set_time_limit(0);

$result = qy_fetch($target, $method);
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
    $body = qy_rewrite_js($body, $effective);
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
    header('Cache-Control: private, no-store');
    header('X-Accel-Buffering: no');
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
