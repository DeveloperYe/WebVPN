<?php
declare(strict_types=1);

const QY_SITE = '轻页';
const QY_SESSION_DAYS = 30;
const QY_MAX_BODY = 8388608;
define('QY_DATA_DIR', rtrim(sys_get_temp_dir(), '/\\') . '/qy_' . substr(hash('sha256', __DIR__ . '|qy'), 0, 16));

ini_set('display_errors', '0');
error_reporting(E_ALL);

function qy_config(): array
{
    static $config = null;
    if ($config === null) {
        $config = require __DIR__ . '/config.php';
    }
    return $config;
}

define('QY_BASE_HOST', (string)(qy_config()['base_host'] ?? 'page.yhl.kdns.fr'));

function qy_https(): bool
{
    if (!empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off') {
        return true;
    }
    return (int)($_SERVER['SERVER_PORT'] ?? 0) === 443;
}

function qy_h($value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function qy_cors_origin(): ?string
{
    $origin = (string)($_SERVER['HTTP_ORIGIN'] ?? '');
    if ($origin === '') {
        return null;
    }
    $parts = parse_url($origin);
    if (!is_array($parts) || strtolower((string)($parts['scheme'] ?? '')) !== 'https') {
        return null;
    }
    $host = strtolower(rtrim((string)($parts['host'] ?? ''), '.'));
    if ($host === QY_BASE_HOST || str_ends_with($host, '.' . QY_BASE_HOST)) {
        return 'https://' . $host;
    }
    return null;
}

function qy_ensure_data_dir(): void
{
    if (!is_dir(QY_DATA_DIR)) {
        @mkdir(QY_DATA_DIR, 0700, true);
    }
    $sessions = QY_DATA_DIR . '/sess';
    if (!is_dir($sessions)) {
        @mkdir($sessions, 0700, true);
    }
}

function qy_boot(): void
{
    if (PHP_SAPI === 'cli') {
        return;
    }

    qy_ensure_data_dir();

    if (!qy_https()) {
        $uri = (string)($_SERVER['REQUEST_URI'] ?? '/');
        if (strpos($uri, '/.well-known/') !== 0) {
            $host = str_replace(["\r", "\n"], '', (string)($_SERVER['HTTP_HOST'] ?? 'page.yhl.kdns.fr'));
            header('Location: https://' . $host . $uri, true, 301);
            exit;
        }
    }

    header_remove('X-Powered-By');
    header('X-Robots-Tag: noindex, nofollow');
    $corsOrigin = qy_cors_origin();
    if ($corsOrigin !== null) {
        header('Access-Control-Allow-Origin: ' . $corsOrigin);
        header('Access-Control-Allow-Credentials: true');
        header('Access-Control-Expose-Headers: Content-Range, Content-Length, Content-Disposition, Accept-Ranges');
        header('Vary: Origin');
    }

    if (session_status() !== PHP_SESSION_ACTIVE) {
        ini_set('session.save_path', QY_DATA_DIR . '/sess');
        ini_set('session.gc_maxlifetime', (string)(QY_SESSION_DAYS * 86400));
        ini_set('session.gc_probability', '1');
        ini_set('session.gc_divisor', '100');
        ini_set('session.use_strict_mode', '1');
        ini_set('session.use_only_cookies', '1');
        session_name('qy_s3');
        session_set_cookie_params([
            'lifetime' => QY_SESSION_DAYS * 86400,
            'path' => '/',
            'domain' => '.' . QY_BASE_HOST,
            'secure' => qy_https(),
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
        session_start();
    }
}

qy_boot();

if (PHP_SAPI !== 'cli' && isset($_SERVER['SCRIPT_FILENAME'])
    && realpath((string)$_SERVER['SCRIPT_FILENAME']) === __FILE__) {
    http_response_code(404);
    exit;
}

function qy_ua_hash(): string
{
    return hash('sha256', (string)($_SERVER['HTTP_USER_AGENT'] ?? ''));
}

function qy_logged_in(): bool
{
    if (empty($_SESSION['qy_ok'])) {
        return false;
    }
    if (($_SESSION['qy_ua'] ?? '') !== qy_ua_hash()) {
        return false;
    }
    if ((int)($_SESSION['qy_exp'] ?? 0) < time()) {
        return false;
    }
    return true;
}

function qy_touch_session(): void
{
    $_SESSION['qy_exp'] = time() + QY_SESSION_DAYS * 86400;
}

function qy_require_login(): void
{
    if (!qy_logged_in()) {
        header('Location: https://' . QY_BASE_HOST . '/', true, 302);
        exit;
    }
    qy_touch_session();
}

function qy_check_password(string $password): bool
{
    $stored = (string)(qy_config()['password'] ?? '');
    $parts = explode('$', $stored);
    if (count($parts) !== 4 || $parts[0] !== 'pbkdf2_sha256') {
        return false;
    }
    $iterations = (int)$parts[1];
    $salt = base64_decode($parts[2], true);
    $wanted = base64_decode($parts[3], true);
    if ($salt === false || $wanted === false || $iterations < 1000) {
        return false;
    }
    $got = hash_pbkdf2('sha256', $password, $salt, $iterations, strlen($wanted), true);
    return hash_equals($wanted, $got);
}

function qy_throttle_file(): string
{
    $ip = (string)($_SERVER['REMOTE_ADDR'] ?? '');
    return QY_DATA_DIR . '/login_' . substr(hash('sha256', $ip), 0, 16) . '.json';
}

function qy_throttle_read(): array
{
    $file = qy_throttle_file();
    if (!is_file($file)) {
        return [];
    }
    $raw = @file_get_contents($file);
    $data = json_decode((string)$raw, true);
    if (!is_array($data)) {
        return [];
    }
    $cutoff = time() - 900;
    return array_values(array_filter($data, static function ($item) use ($cutoff): bool {
        return is_int($item) && $item > $cutoff;
    }));
}

function qy_throttle_write(array $data): void
{
    @file_put_contents(qy_throttle_file(), json_encode(array_values($data)), LOCK_EX);
}

function qy_b64u_enc(string $value): string
{
    return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
}

function qy_b64u_dec(string $value): ?string
{
    $value = strtr($value, '-_', '+/');
    $pad = strlen($value) % 4;
    if ($pad !== 0) {
        $value .= str_repeat('=', 4 - $pad);
    }
    $out = base64_decode($value, true);
    return $out === false ? null : $out;
}

function qy_b32_encode(string $data): string
{
    $alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
    $out = '';
    $buffer = 0;
    $bits = 0;
    $length = strlen($data);
    for ($i = 0; $i < $length; $i++) {
        $buffer = ($buffer << 8) | ord($data[$i]);
        $bits += 8;
        while ($bits >= 5) {
            $bits -= 5;
            $out .= $alphabet[($buffer >> $bits) & 31];
        }
        $buffer &= (1 << $bits) - 1;
    }
    if ($bits > 0) {
        $out .= $alphabet[($buffer << (5 - $bits)) & 31];
    }
    return $out;
}

function qy_b32_decode(string $token): ?string
{
    if ($token === '') {
        return null;
    }
    $alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
    $out = '';
    $buffer = 0;
    $bits = 0;
    $length = strlen($token);
    for ($i = 0; $i < $length; $i++) {
        $pos = strpos($alphabet, $token[$i]);
        if ($pos === false) {
            return null;
        }
        $buffer = ($buffer << 5) | $pos;
        $bits += 5;
        if ($bits >= 8) {
            $bits -= 8;
            $out .= chr(($buffer >> $bits) & 0xFF);
            $buffer &= (1 << $bits) - 1;
        }
    }
    if ($bits > 0 && $buffer !== 0) {
        return null;
    }
    return $out;
}

function qy_subdomain_url(string $url): string
{
    $parts = parse_url($url);
    if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
        return $url;
    }
    $scheme = strtolower((string)$parts['scheme']);
    if ($scheme !== 'http' && $scheme !== 'https') {
        return $url;
    }
    if (isset($parts['user']) || isset($parts['pass'])) {
        return $url;
    }
    $host = strtolower(trim((string)$parts['host'], '[]'));
    if ($host === '' || strpos($host, ':') !== false) {
        return $url;
    }
    if ($host === QY_BASE_HOST || str_ends_with($host, '.' . QY_BASE_HOST)) {
        return $url;
    }
    if (isset($parts['port'])
        && !(($scheme === 'http' && (int)$parts['port'] === 80)
            || ($scheme === 'https' && (int)$parts['port'] === 443))) {
        return $url;
    }
    $token = qy_b32_encode(($scheme === 'https' ? 's' : 'h') . '|' . $host);
    if (strlen($token) > 63) {
        return $url;
    }
    $path = (string)($parts['path'] ?? '/');
    if ($path === '') {
        $path = '/';
    }
    $query = isset($parts['query']) ? '?' . $parts['query'] : '';
    $fragment = isset($parts['fragment']) ? '#' . $parts['fragment'] : '';
    return 'https://' . $token . '.' . QY_BASE_HOST . $path . $query . $fragment;
}

function qy_parse_subdomain_host(string $host): ?array
{
    $host = strtolower((string)preg_replace('/:\d+$/', '', $host));
    $suffix = '.' . QY_BASE_HOST;
    if (!str_ends_with($host, $suffix)) {
        return null;
    }
    $label = substr($host, 0, -strlen($suffix));
    if ($label === '' || strpos($label, '.') !== false) {
        return null;
    }
    if (preg_match('/^([a-z2-7]+)-([0-9]+)$/', $label, $labelMatch)) {
        // Optional numeric suffix: several distinct origins (separate TCP
        // connections) can represent the same target for parallel downloads.
        $label = $labelMatch[1];
    }
    $decoded = qy_b32_decode($label);
    if ($decoded === null || $decoded === '') {
        return null;
    }
    $sep = strpos($decoded, '|');
    if ($sep === false) {
        return null;
    }
    $flag = substr($decoded, 0, $sep);
    $target = strtolower(substr($decoded, $sep + 1));
    if (($flag !== 's' && $flag !== 'h') || $target === '') {
        return null;
    }
    if (!preg_match('/^[a-z0-9][a-z0-9.-]*$/', $target) || strpos($target, '..') !== false) {
        return null;
    }
    return ['scheme' => $flag === 's' ? 'https' : 'http', 'host' => $target];
}

function qy_proxy_path(string $url): string
{
    return qy_subdomain_url($url);
}

function qy_normalize_path(string $path): string
{
    $leading = $path !== '' && $path[0] === '/';
    $parts = explode('/', $path);
    $out = [];
    foreach ($parts as $part) {
        if ($part === '.') {
            continue;
        }
        if ($part === '..') {
            if (count($out) > ($leading ? 1 : 0)) {
                array_pop($out);
            }
            continue;
        }
        $out[] = $part;
    }
    $result = implode('/', $out);
    if ($leading && ($result === '' || $result[0] !== '/')) {
        $result = '/' . $result;
    }
    if ($path !== '' && substr($path, -1) === '/' && substr($result, -1) !== '/') {
        $result .= '/';
    }
    return $result === '' ? '/' : $result;
}

function qy_url_join(string $base, string $relative): string
{
    $relative = trim($relative);
    if ($relative === '') {
        return $base;
    }
    if (preg_match('~^[A-Za-z][A-Za-z0-9+.-]*:~', $relative)) {
        return $relative;
    }
    $b = parse_url($base);
    if (!is_array($b) || empty($b['scheme']) || empty($b['host'])) {
        return $relative;
    }
    $scheme = $b['scheme'];
    $authority = $b['host'] . (isset($b['port']) ? ':' . $b['port'] : '');
    if (substr($relative, 0, 2) === '//') {
        return $scheme . ':' . $relative;
    }
    if ($relative[0] === '#') {
        return $base . $relative;
    }
    if ($relative[0] === '?') {
        return $scheme . '://' . $authority . ($b['path'] ?? '/') . $relative;
    }
    $path = $relative;
    if ($path[0] !== '/') {
        $basePath = (string)($b['path'] ?? '/');
        $slash = strrpos($basePath, '/');
        $dir = $slash === false ? '/' : substr($basePath, 0, $slash + 1);
        $path = $dir . $path;
    }
    return $scheme . '://' . $authority . qy_normalize_path($path);
}

function qy_rewrite_url(string $url, string $base): string
{
    $url = trim($url);
    if ($url === '' || $url[0] === '#') {
        return $url;
    }
    if (preg_match('~^(?:javascript|mailto|tel|data|blob|about|file|ftp|ws|wss):~i', $url)) {
        return $url;
    }
    $absolute = qy_url_join($base, $url);
    $parts = parse_url($absolute);
    if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
        return $url;
    }
    $scheme = strtolower((string)$parts['scheme']);
    if ($scheme !== 'http' && $scheme !== 'https') {
        return $url;
    }
    $fragment = '';
    $hash = strpos($absolute, '#');
    if ($hash !== false) {
        $fragment = substr($absolute, $hash);
        $absolute = substr($absolute, 0, $hash);
    }
    return qy_proxy_path($absolute) . $fragment;
}

function qy_rewrite_srcset(string $srcset, string $base): string
{
    if (stripos($srcset, 'data:') !== false) {
        return $srcset;
    }
    $pieces = preg_split('/\s*,\s*/', $srcset);
    if (!is_array($pieces)) {
        return $srcset;
    }
    $out = [];
    foreach ($pieces as $piece) {
        $piece = trim($piece);
        if ($piece === '') {
            continue;
        }
        $bits = preg_split('/\s+/', $piece, 2);
        if (!is_array($bits)) {
            continue;
        }
        $url = qy_rewrite_url($bits[0], $base);
        $out[] = $url . (isset($bits[1]) ? ' ' . $bits[1] : '');
    }
    return implode(', ', $out);
}

function qy_rewrite_js(string $js, string $base): string
{
    $js = (string)preg_replace_callback(
        '~((?:(?:window|document)\.)?location(?:\.href)?\s*=\s*)(["\'])(https?://[^"\']+)\2~i',
        static function (array $m) use ($base): string {
            return $m[1] . $m[2] . qy_rewrite_url($m[3], $base) . $m[2];
        },
        $js
    );
    $js = (string)preg_replace_callback(
        '~((?:(?:window|document)\.)?location\.(?:replace|assign)\s*\(\s*)(["\'])(https?://[^"\']+)\2~i',
        static function (array $m) use ($base): string {
            return $m[1] . $m[2] . qy_rewrite_url($m[3], $base) . $m[2];
        },
        $js
    );
    return $js;
}

function qy_rewrite_css(string $css, string $base): string
{
    $css = (string)preg_replace_callback(
        '~url\(\s*([\'"]?)(.*?)\1\s*\)~is',
        static function (array $m) use ($base): string {
            $url = trim($m[2]);
            if ($url === '' || $url[0] === '#' || stripos($url, 'data:') === 0) {
                return $m[0];
            }
            return 'url(' . $m[1] . qy_rewrite_url($url, $base) . $m[1] . ')';
        },
        $css
    );
    $css = (string)preg_replace_callback(
        '~@import\s+([\'"])(.*?)\1~i',
        static function (array $m) use ($base): string {
            return '@import ' . $m[1] . qy_rewrite_url($m[2], $base) . $m[1];
        },
        $css
    );
    return $css;
}

function qy_js_hook(string $base): string
{
    $baseJson = json_encode($base, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
    $hostJson = json_encode(QY_BASE_HOST, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
    $template = <<<'JS'
(function(){
  var BASE = __BASE__;
  var HOSTBASE = __HOSTBASE__;
  var B32 = 'abcdefghijklmnopqrstuvwxyz234567';
  function encB32(s){
    var out = '', buf = 0, bits = 0;
    for (var i = 0; i < s.length; i++){
      buf = (buf << 8) | (s.charCodeAt(i) & 255);
      bits += 8;
      while (bits >= 5){ bits -= 5; out += B32[(buf >> bits) & 31]; }
      buf &= (1 << bits) - 1;
    }
    if (bits > 0) out += B32[(buf << (5 - bits)) & 31];
    return out;
  }
  function isOurs(host){
    host = (host || '').toLowerCase();
    return host === HOSTBASE || (host.length > HOSTBASE.length && host.slice(-1 - HOSTBASE.length) === '.' + HOSTBASE);
  }
  function toP(u){
    try {
      var a = new URL(u, BASE);
      if (a.protocol !== 'http:' && a.protocol !== 'https:') return u;
      if (isOurs(a.hostname)) return a.href;
      var tok = encB32((a.protocol === 'https:' ? 's' : 'h') + '|' + a.hostname.toLowerCase());
      if (tok.length > 63) return u;
      return a.protocol + '//' + tok + '.' + HOSTBASE + a.pathname + a.search + a.hash;
    } catch(e) { return u; }
  }
  try {
    document.addEventListener('click', function(e){
      var el = e.target && e.target.closest ? e.target.closest('a[href]') : null;
      if (!el) return;
      if (el.id === 'qy-home') {
        e.stopImmediatePropagation();
        e.preventDefault();
        location.href = 'https://' + HOSTBASE + '/';
        return;
      }
      var h = el.getAttribute('href');
      if (!h || h.charAt(0) === '#' || /^(javascript|mailto|tel|data|blob):/i.test(h)) return;
      var hu = null;
      try { hu = new URL(h, BASE).hostname; } catch(err) {}
      if (hu && isOurs(hu)) { e.stopImmediatePropagation(); return; }
      var p = toP(h);
      if (p !== h) { e.preventDefault(); e.stopImmediatePropagation(); location.href = p; }
    }, true);
    if (window.fetch) {
      var of = window.fetch;
      window.fetch = function(input, init){
        try {
          if (typeof input === 'string') input = toP(input);
          else if (input && input.url) {
            var pu = toP(input.url);
            if (pu !== input.url) input = new Request(pu, input);
          }
        } catch(e) {}
        return of.call(this, input, init);
      };
    }
    var ox = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function(method, url){
      try { if (typeof url === 'string') arguments[1] = toP(url); } catch(e) {}
      return ox.apply(this, arguments);
    };
    var ow = window.open;
    if (ow) {
      window.open = function(u){
        try { if (typeof u === 'string') u = toP(u); } catch(e) {}
        return ow.call(window, u);
      };
    }
    if (window.EventSource) {
      var OE = window.EventSource;
      var ESW = function(u, o){
        try { if (typeof u === 'string') u = toP(u); } catch(e) {}
        return new OE(u, o);
      };
      ESW.prototype = OE.prototype;
      ['CONNECTING', 'OPEN', 'CLOSED'].forEach(function(k){
        try { ESW[k] = OE[k]; } catch(e) {}
      });
      window.EventSource = ESW;
    }
    if (window.Worker) {
      var OWk = window.Worker;
      var WkW = function(u, o){
        try { if (typeof u === 'string') u = toP(u); } catch(e) {}
        return new OWk(u, o);
      };
      WkW.prototype = OWk.prototype;
      window.Worker = WkW;
    }
    if (navigator.sendBeacon) {
      var osb = navigator.sendBeacon.bind(navigator);
      navigator.sendBeacon = function(u, d){
        try { if (typeof u === 'string') u = toP(u); } catch(e) {}
        return osb(u, d);
      };
    }
    if (navigator.serviceWorker && navigator.serviceWorker.register) {
      try {
        var osr = navigator.serviceWorker.register.bind(navigator.serviceWorker);
        navigator.serviceWorker.register = function(u, o){
          try { if (typeof u === 'string') u = toP(u); } catch(e) {}
          return osr(u, o);
        };
      } catch(e) {}
    }
    if (window.WebSocket) {
      function qyB64(bytes) {
        var s = '';
        for (var i = 0; i < bytes.length; i += 0x8000) {
          s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
        }
        return btoa(s);
      }
      function qyUnB64(s) {
        var raw = atob(s || '');
        var out = new Uint8Array(raw.length);
        for (var i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
        return out;
      }
      function qyCloseEvent(code, reason, clean) {
        try {
          return new CloseEvent('close', {code: code, reason: reason || '', wasClean: !!clean});
        } catch(e) {
          return new Event('close');
        }
      }
      class QyWebSocket extends EventTarget {
        constructor(url, protocols) {
          super();
          this.CONNECTING = 0; this.OPEN = 1; this.CLOSING = 2; this.CLOSED = 3;
          this.readyState = 0;
          this.binaryType = 'blob';
          this.protocol = '';
          this.extensions = '';
          this.onopen = null; this.onmessage = null; this.onerror = null; this.onclose = null;
          this._sendChain = Promise.resolve();
          this._protocols = [];
          if (protocols !== undefined) {
            var plist = Array.isArray(protocols) ? protocols.slice() : [protocols];
            for (var pi = 0; pi < plist.length; pi++) {
              if (typeof plist[pi] !== 'string' || !/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(plist[pi]) || plist.indexOf(plist[pi]) !== pi) {
                throw new DOMException('Invalid subprotocol', 'SyntaxError');
              }
            }
            this._protocols = plist;
          }
          var a;
          try { a = new URL(url, BASE); } catch(e) { throw new DOMException('Invalid URL', 'SyntaxError'); }
          if (a.protocol === 'http:') a = new URL(a.href.replace(/^http:/, 'ws:'));
          else if (a.protocol === 'https:') a = new URL(a.href.replace(/^https:/, 'wss:'));
          if (a.protocol !== 'ws:' && a.protocol !== 'wss:') throw new DOMException('Invalid URL', 'SyntaxError');
          this.url = a.href;
          var rb = new Uint8Array(16);
          crypto.getRandomValues(rb);
          var id = '';
          for (var bi = 0; bi < rb.length; bi++) id += ('0' + rb[bi].toString(16)).slice(-2);
          this._id = id;
          var sse = new URL('/.qy_ws_sse', location.origin);
          sse.searchParams.set('id', id);
          sse.searchParams.set('url', a.href);
          if (this._protocols.length) sse.searchParams.set('protocols', JSON.stringify(this._protocols));
          var es;
          try {
            es = new window.EventSource(sse.href);
          } catch(e) {
            this.readyState = 3;
            throw e;
          }
          this._es = es;
          var self = this;
          es.addEventListener('qyopen', function(e){
            try {
              var d = JSON.parse(e.data || '{}');
              self.protocol = d.protocol || '';
              self.readyState = 1;
              self._emit('open', new Event('open'));
            } catch(err) { self._fail(); }
          });
          es.addEventListener('qymessage', function(e){
            try {
              var d = JSON.parse(e.data || '{}');
              var bytes = qyUnB64(d.b64 || '');
              var payload;
              if (d.type === 'text') payload = new TextDecoder().decode(bytes);
              else if (self.binaryType === 'arraybuffer') payload = bytes.buffer;
              else payload = new Blob([bytes]);
              self._emit('message', new MessageEvent('message', {data: payload}));
            } catch(err) { self._fail(); }
          });
          es.addEventListener('qyclose', function(e){
            try {
              var d = JSON.parse(e.data || '{}');
              self._finish(d.code || 1000, d.reason || '', true);
            } catch(err) { self._finish(1006, '', false); }
          });
          es.addEventListener('qyerror', function(e){
            self._fail();
          });
          es.addEventListener('error', function(){
            if (self.readyState !== 3) self._fail();
          });
        }
        _emit(type, ev) {
          try { this.dispatchEvent(ev); } catch(e) {}
          var h = this['on' + type];
          if (typeof h === 'function') {
            try { h.call(this, ev); } catch(e) {}
          }
        }
        _finish(code, reason, clean) {
          if (this.readyState === 3) return;
          this.readyState = 3;
          try { this._es.close(); } catch(e) {}
          this._emit('close', qyCloseEvent(code, reason, clean));
        }
        _fail() {
          if (this.readyState === 3) return;
          this.readyState = 3;
          try { this._es.close(); } catch(e) {}
          this._emit('error', new Event('error'));
          this._emit('close', qyCloseEvent(1006, '', false));
        }
        send(data) {
          if (this.readyState !== 1) throw new DOMException('WebSocket is not open', 'InvalidStateError');
          var self = this;
          this._sendChain = this._sendChain.then(async function(){
            var type = 'text', bytes;
            if (typeof data === 'string') {
              bytes = new TextEncoder().encode(data);
            } else if (data instanceof Blob) {
              type = 'binary';
              bytes = new Uint8Array(await data.arrayBuffer());
            } else if (data instanceof ArrayBuffer) {
              type = 'binary';
              bytes = new Uint8Array(data);
            } else if (ArrayBuffer.isView(data)) {
              type = 'binary';
              bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
            } else {
              bytes = new TextEncoder().encode(String(data));
            }
            await of('/.qy_ws_send?id=' + encodeURIComponent(self._id), {
              method: 'POST',
              headers: {'Content-Type': 'application/json'},
              body: JSON.stringify({type: type, b64: qyB64(bytes)})
            });
          }).catch(function(){});
        }
        close(code, reason) {
          if (this.readyState === 2 || this.readyState === 3) return;
          this.readyState = 2;
          var self = this;
          var c = code === undefined ? 1000 : code;
          var r = reason === undefined ? '' : String(reason);
          this._sendChain = this._sendChain.then(function(){
            return of('/.qy_ws_send?id=' + encodeURIComponent(self._id), {
              method: 'POST',
              headers: {'Content-Type': 'application/json'},
              body: JSON.stringify({type: 'close', code: c, reason: r})
            });
          }).catch(function(){});
        }
      }
      ['CONNECTING', 'OPEN', 'CLOSING', 'CLOSED'].forEach(function(k, i){
        try { QyWebSocket[k] = i; QyWebSocket.prototype[k] = i; } catch(e) {}
      });
      window.WebSocket = QyWebSocket;
    }
  } catch(e) {}
})();
JS;
    return str_replace(['__BASE__', '__HOSTBASE__'], [(string)$baseJson, (string)$hostJson], $template);
}

function qy_ast_rewrite(string $code, string $sourceType = 'script'): string
{
    static $disabled = false;
    if ($disabled || $code === '' || strlen($code) > 4194304) {
        return $code;
    }
    if (!preg_match('/\b(?:this|eval|location|window|self|globalThis|document|parent|top)\b/', $code)) {
        return $code;
    }
    $cacheDir = QY_DATA_DIR . '/ast';
    $cacheFile = $cacheDir . '/' . hash('sha256', $sourceType . "\0" . $code) . '.js';
    if (is_file($cacheFile)) {
        $cached = @file_get_contents($cacheFile);
        if (is_string($cached)) {
            return $cached;
        }
    }
    if (!function_exists('proc_open')) {
        return $code;
    }
    $payload = json_encode(['code' => $code, 'sourceType' => $sourceType], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    if (!is_string($payload)) {
        return $code;
    }
    $proc = @proc_open(
        ['/usr/local/bin/node22', __DIR__ . '/ast/ast_worker.cjs'],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pipes
    );
    if (!is_resource($proc)) {
        $disabled = true;
        return $code;
    }
    fwrite($pipes[0], $payload);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $exit = proc_close($proc);
    if ($exit !== 0 || !is_string($out) || $out === '') {
        return $code;
    }
    if (!is_dir($cacheDir)) {
        @mkdir($cacheDir, 0700, true);
    }
    @file_put_contents($cacheFile, $out);
    return $out;
}

function qy_webvpn_bootstrap(string $base): string
{
    $parts = parse_url($base);
    $scheme = strtolower((string)($parts['scheme'] ?? 'https'));
    $host = strtolower((string)($parts['host'] ?? ''));
    $reqHost = strtolower((string)preg_replace('/:\d+$/', '', (string)($_SERVER['HTTP_HOST'] ?? QY_BASE_HOST)));
    $reqUri = (string)($_SERVER['REQUEST_URI'] ?? '/');
    $flags = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT;
    $convert = <<<'JS'
const __qyA='abcdefghijklmnopqrstuvwxyz234567';
function __qyEnc(s){var out='',buf=0,bits=0;for(var i=0;i<s.length;i++){buf=(buf<<8)|s.charCodeAt(i);bits+=8;while(bits>=5){bits-=5;out+=__qyA[(buf>>bits)&31];}buf&=(1<<bits)-1;}if(bits>0)out+=__qyA[(buf<<(5-bits))&31];return out;}
function __qyDec(s){var out='',buf=0,bits=0;for(var i=0;i<s.length;i++){var v=__qyA.indexOf(s[i]);if(v<0)return '';buf=(buf<<5)|v;bits+=5;if(bits>=8){bits-=8;out+=String.fromCharCode((buf>>bits)&255);buf&=(1<<bits)-1;}}return out;}
globalThis.encodeHost=function(host){var useHttps=!(window.webvpn&&window.webvpn.protocol==='http:');return __qyEnc((useHttps?'s':'h')+'|'+String(host).toLowerCase());};
globalThis.decodeHost=function(sub){var d=__qyDec(String(sub).toLowerCase());var i=d.indexOf('|');return i>=0?d.slice(i+1):d;};
JS;
    $interceptPath = __DIR__ . '/qy_full_intercept.js';
    $intercept = is_file($interceptPath) ? (string)file_get_contents($interceptPath) : '';
    $template = <<<'JS'
(function(){
  var wp = self.webvpn = {
    siteUrl: __QY_SITE__,
    protocol: __QY_PROTOCOL__,
    sourceUrl: __QY_SOURCE__,
    pageUrl: __QY_PAGE__,
    hostname: __QY_HOST__,
    httpVpnDomain: __QY_DOMAIN__,
    httpsVpnDomain: __QY_DOMAIN__,
    base: '',
    debugLog: false,
    disableJump: false,
    confirmJump: false,
    isMainSession: false,
    shareId: '',
    astRewrite: true
  };
  var convertDomainsCode = __QY_CONVERT__;
  wp.convertDomainsCode = convertDomainsCode;
  try { new Function(convertDomainsCode)(); } catch(e) {}
  wp.intercept_code = __QY_INTERCEPT__;
})();
JS;
    return str_replace(
        ['__QY_SITE__', '__QY_PROTOCOL__', '__QY_SOURCE__', '__QY_PAGE__', '__QY_HOST__', '__QY_DOMAIN__', '__QY_CONVERT__', '__QY_INTERCEPT__'],
        [
            json_encode('https://' . QY_BASE_HOST, $flags),
            json_encode($scheme . ':', $flags),
            json_encode($base, $flags),
            json_encode('https://' . $reqHost . $reqUri, $flags),
            json_encode($host, $flags),
            json_encode('.' . QY_BASE_HOST, $flags),
            json_encode($convert, $flags),
            json_encode($intercept, $flags),
        ],
        $template
    );
}

function qy_rewrite_html(string $html, string $base): string
{
    if (!class_exists('DOMDocument')) {
        return $html;
    }

    $previous = libxml_use_internal_errors(true);
    $doc = new DOMDocument('1.0', 'UTF-8');
    $doc->preserveWhiteSpace = true;
    $doc->formatOutput = false;
    $ok = $doc->loadHTML('<?xml encoding="utf-8" ?>' . $html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_COMPACT);
    libxml_clear_errors();
    libxml_use_internal_errors($previous);
    if (!$ok) {
        return $html;
    }

    $xpath = new DOMXPath($doc);
    foreach ($xpath->query('//processing-instruction()') as $pi) {
        if ($pi->parentNode) {
            $pi->parentNode->removeChild($pi);
        }
    }
    foreach ($xpath->query('//comment()') as $comment) {
        if (strpos((string)$comment->nodeValue, '?xml') !== false && $comment->parentNode) {
            $comment->parentNode->removeChild($comment);
        }
    }

    $baseTags = [];
    foreach ($doc->getElementsByTagName('base') as $baseTag) {
        $baseTags[] = $baseTag;
    }
    $useBase = $base;
    foreach ($baseTags as $baseTag) {
        if ($baseTag->hasAttribute('href')) {
            $useBase = qy_url_join($useBase, trim($baseTag->getAttribute('href')));
        }
        if ($baseTag->parentNode) {
            $baseTag->parentNode->removeChild($baseTag);
        }
    }

    $elements = [];
    foreach ($doc->getElementsByTagName('*') as $element) {
        $elements[] = $element;
    }

    foreach ($elements as $element) {
        if (!($element instanceof DOMElement)) {
            continue;
        }
        $tag = strtolower($element->nodeName);

        if ($tag === 'form') {
            continue;
        }

        if ($tag === 'style') {
            $element->nodeValue = qy_rewrite_css((string)$element->nodeValue, $useBase);
            continue;
        }

        if ($tag === 'script' && !$element->hasAttribute('src')) {
            $scriptType = strtolower(trim($element->getAttribute('type')));
            $jsLike = $scriptType === ''
                || $scriptType === 'module'
                || strpos($scriptType, 'javascript') !== false
                || $scriptType === 'application/ecmascript'
                || $scriptType === 'text/ecmascript';
            if ($jsLike) {
                $scriptCode = qy_rewrite_js((string)$element->nodeValue, $useBase);
                $sourceType = ($scriptType === 'module' || preg_match('~^\s*(?:import\b|export\b)~m', $scriptCode)) ? 'module' : 'script';
                $element->nodeValue = qy_ast_rewrite($scriptCode, $sourceType);
            }
        }

        if ($tag === 'meta') {
            $httpEquiv = strtolower(trim($element->getAttribute('http-equiv')));
            if ($httpEquiv === 'content-security-policy') {
                if ($element->parentNode) {
                    $element->parentNode->removeChild($element);
                }
                continue;
            }
            if ($httpEquiv === 'refresh') {
                $content = $element->getAttribute('content');
                $content = (string)preg_replace_callback(
                    '~(url\s*=\s*)(?:"([^"]*)"|\'([^\']*)\'|([^\s;]+))~i',
                    static function (array $m) use ($useBase): string {
                        $raw = (string)($m[2] ?? '');
                        if ($raw === '') {
                            $raw = (string)($m[3] ?? '');
                        }
                        if ($raw === '') {
                            $raw = (string)($m[4] ?? '');
                        }
                        return $m[1] . '"' . qy_rewrite_url($raw, $useBase) . '"';
                    },
                    $content
                );
                $element->setAttribute('content', $content);
            }
            if ($element->hasAttribute('charset') || $httpEquiv === 'content-type') {
                if ($element->parentNode) {
                    $element->parentNode->removeChild($element);
                }
                continue;
            }
        }

        if (!$element->hasAttributes()) {
            continue;
        }

        $attributes = [];
        foreach ($element->attributes as $attribute) {
            $attributes[] = $attribute;
        }
        foreach ($attributes as $attribute) {
            $name = strtolower($attribute->nodeName);
            if ($name === 'style') {
                $element->setAttribute($attribute->nodeName, qy_rewrite_css((string)$attribute->value, $useBase));
                continue;
            }
            if ($name === 'srcset') {
                $element->setAttribute($attribute->nodeName, qy_rewrite_srcset((string)$attribute->value, $useBase));
                continue;
            }
            if ($name === 'integrity') {
                $element->removeAttribute($attribute->nodeName);
                continue;
            }
            if ($name === 'ping') {
                $element->removeAttribute($attribute->nodeName);
                continue;
            }
            if ($name === 'action' || $name === 'formaction') {
                continue;
            }
            if (in_array($name, ['href', 'src', 'poster', 'data', 'cite', 'xlink:href'], true)) {
                $element->setAttribute($attribute->nodeName, qy_rewrite_url((string)$attribute->value, $useBase));
            }
        }
    }

    $forms = [];
    foreach ($doc->getElementsByTagName('form') as $form) {
        $forms[] = $form;
    }
    foreach ($forms as $form) {
        $action = $form->getAttribute('action');
        $absolute = $action === '' ? $useBase : qy_url_join($useBase, $action);
        $method = strtolower(trim($form->getAttribute('method')));
        if ($method === '') {
            $method = 'get';
        }
        $form->setAttribute('action', qy_proxy_path($absolute));
        if ($form->hasAttribute('enctype') && stripos($form->getAttribute('enctype'), 'multipart') !== false) {
            $hasFile = false;
            foreach ($form->getElementsByTagName('input') as $input) {
                if (strtolower($input->getAttribute('type')) === 'file') {
                    $hasFile = true;
                    break;
                }
            }
            if (!$hasFile) {
                $form->setAttribute('enctype', 'application/x-www-form-urlencoded');
            }
        }
    }

    $head = $doc->getElementsByTagName('head')->item(0);
    if ($head) {
        $charsetMeta = $doc->createElement('meta');
        $charsetMeta->setAttribute('charset', 'utf-8');
        $head->insertBefore($charsetMeta, $head->firstChild);

        $bootstrap = $doc->createElement('script');
        $bootstrap->appendChild($doc->createTextNode(qy_webvpn_bootstrap($useBase)));
        $head->insertBefore($bootstrap, $charsetMeta->nextSibling);

        $script = $doc->createElement('script');
        $script->appendChild($doc->createTextNode(qy_js_hook($useBase)));
        $head->insertBefore($script, $bootstrap->nextSibling);

        $interceptEval = $doc->createElement('script');
        $interceptEval->appendChild($doc->createTextNode('try { eval(self.webvpn.intercept_code || ""); } catch (e) {}'));
        $head->insertBefore($interceptEval, $script->nextSibling);

        $robots = $doc->createElement('meta');
        $robots->setAttribute('name', 'robots');
        $robots->setAttribute('content', 'noindex,nofollow');
        $head->appendChild($robots);
    }

    $body = $doc->getElementsByTagName('body')->item(0);
    if ($body) {
        $home = $doc->createElement('a');
        $home->setAttribute('href', 'https://' . QY_BASE_HOST . '/');
        $home->setAttribute('id', 'qy-home');
        $home->setAttribute('aria-label', '返回轻页');
        $home->setAttribute(
            'style',
            'position:fixed;right:10px;bottom:10px;z-index:2147483647;padding:3px 9px;border-radius:999px;'
            . 'background:rgba(255,255,255,.86);color:#2d3a33;font:12px/1.6 system-ui,sans-serif;'
            . 'text-decoration:none;border:1px solid rgba(0,0,0,.09);box-shadow:0 1px 4px rgba(0,0,0,.12);'
        );
        $home->appendChild($doc->createTextNode('轻页'));
        $body->appendChild($home);
    }

    return (string)$doc->saveHTML();
}

function qy_is_public_ip(string $ip): bool
{
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return false;
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
        return false;
    }
    $long = ip2long($ip);
    if ($long === false) {
        return false;
    }
    $blocks = [
        ['0.0.0.0', 8],
        ['100.64.0.0', 10],
        ['169.254.0.0', 16],
        ['192.0.0.0', 24],
        ['192.0.2.0', 24],
        ['198.18.0.0', 15],
        ['198.51.100.0', 24],
        ['203.0.113.0', 24],
        ['224.0.0.0', 4],
        ['240.0.0.0', 4],
    ];
    foreach ($blocks as [$network, $bits]) {
        $mask = $bits === 0 ? 0 : ((0xFFFFFFFF << (32 - $bits)) & 0xFFFFFFFF);
        if (($long & $mask) === (ip2long($network) & $mask)) {
            return false;
        }
    }
    return true;
}

function qy_validate_target(string $url): ?array
{
    if ($url === '' || strlen($url) > 4096) {
        return null;
    }
    if (preg_match('/[\x00-\x1f\x7f]/', $url)) {
        return null;
    }
    if (substr($url, 0, 2) === '//') {
        $url = 'https:' . $url;
    }
    $parts = parse_url($url);
    if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
        return null;
    }
    $scheme = strtolower((string)$parts['scheme']);
    if ($scheme !== 'http' && $scheme !== 'https') {
        return null;
    }
    if (isset($parts['user']) || isset($parts['pass'])) {
        return null;
    }
    $host = strtolower(rtrim((string)$parts['host'], '.'));
    $host = trim($host, '[]');
    if ($host === '' || strlen($host) > 253 || !preg_match('/^[a-z0-9.-]+$/', $host)) {
        return null;
    }
    if (strpos($host, '..') !== false || $host[0] === '.' || substr($host, -1) === '-') {
        return null;
    }
    $port = isset($parts['port']) ? (int)$parts['port'] : ($scheme === 'https' ? 443 : 80);
    if ($port !== 80 && $port !== 443) {
        return null;
    }
    if ($host === 'page.yhl.kdns.fr' || $host === 'gozjrsqg.com') {
        return null;
    }
    if ($host === 'localhost' || str_ends_with($host, '.localhost') || str_ends_with($host, '.local')
        || str_ends_with($host, '.internal') || str_ends_with($host, '.lan') || str_ends_with($host, '.home.arpa')) {
        return null;
    }

    if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $ips = [$host];
    } else {
        $ips = gethostbynamel($host);
        if (!is_array($ips) || !$ips) {
            return null;
        }
    }
    foreach ($ips as $ip) {
        if (!qy_is_public_ip($ip) || $ip === '154.222.30.146') {
            return null;
        }
    }

    $hash = strpos($url, '#');
    if ($hash !== false) {
        $url = substr($url, 0, $hash);
    }

    return ['url' => $url, 'scheme' => $scheme, 'host' => $host, 'port' => $port, 'ip' => $ips[0]];
}

function qy_append_query(string $url, array $extra): string
{
    if (!$extra) {
        return $url;
    }
    $fragment = '';
    $hash = strpos($url, '#');
    if ($hash !== false) {
        $fragment = substr($url, $hash);
        $url = substr($url, 0, $hash);
    }
    $last = substr($url, -1);
    $sep = strpos($url, '?') === false ? '?' : (($last === '?' || $last === '&') ? '' : '&');
    return $url . $sep . http_build_query($extra, '', '&', PHP_QUERY_RFC3986) . $fragment;
}

function qy_search_target(string $query): string
{
    $query = trim($query);
    if (preg_match('~^https?://~i', $query)) {
        return $query;
    }
    if (!preg_match('/\s/', $query)
        && preg_match('~^(?:www\.)?[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+(?::\d+)?(?:/.*)?$~', $query)) {
        return 'https://' . $query;
    }
    return 'https://search.yahoo.com/search?p=' . rawurlencode($query);
}

function qy_direct_redirect_target(string $raw): ?string
{
    $raw = trim($raw);
    if ($raw === '' || strlen($raw) > 4096) {
        return null;
    }

    if (preg_match('~^(https?):/*(.*)$~i', $raw, $m)) {
        // Accept both full URLs and the slash-collapsed "https:/host/path" form
        // that nginx may produce while normalising // in a request path.
        $raw = strtolower($m[1]) . '://' . ltrim($m[2], '/');
    } elseif (str_starts_with($raw, '//')) {
        $raw = 'https:' . $raw;
    } elseif (!preg_match('~^[A-Za-z][A-Za-z0-9+.-]*://~', $raw)) {
        if (preg_match('/\s/', $raw) || strpos($raw, '.') === false) {
            return null;
        }
        $raw = 'https://' . $raw;
    }

    $valid = qy_validate_target($raw);
    if ($valid === null) {
        return null;
    }
    $url = (string)$valid['url'];
    $path = strtolower((string)(parse_url($url, PHP_URL_PATH) ?? ''));
    if (preg_match('~\.(?:zip|7z|rar|tar|tgz|gz|xz|bz2|zst|iso|img|exe|msi|dmg|pkg|apk|deb|rpm)$~', $path)) {
        $url = qy_append_query($url, ['__qy_dl' => '1']);
    }
    $dest = qy_subdomain_url($url);
    if ($dest === $url) {
        // Token did not fit in a DNS label (or was already on our own host).
        $dest = '/read.php?_p=' . qy_b64u_enc($url);
    }
    return $dest;
}

function qy_css(): string
{
    return <<<'CSS'
:root{color-scheme:light;--ink:#1b2620;--muted:#75817a;--bg:#f4f6f2;--card:#fff;--line:#dfe5de;--accent:#2e6a4d;--soft:#eaf2ec}
*{box-sizing:border-box}
html,body{min-height:100%;margin:0}
body{background:var(--bg);color:var(--ink);font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;line-height:1.6}
a{color:var(--accent)}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
.login-page{display:flex;align-items:center;justify-content:center;padding:28px 18px}
.login{width:100%;max-width:340px;padding:36px 30px 30px;background:var(--card);border:1px solid var(--line);border-radius:18px;box-shadow:0 12px 40px rgba(28,50,37,.06);text-align:center}
.brandmark{font-size:30px;font-weight:700;letter-spacing:.12em}
.tag{margin:4px 0 24px;color:var(--muted);font-size:13px;letter-spacing:.08em}
.login-form{display:flex;gap:8px}
.login-form input{flex:1;min-width:0;padding:10px 12px;border:1px solid var(--line);border-radius:9px;background:#fcfdfb;color:var(--ink);font:inherit;font-size:14px;outline:none}
.login-form input:focus{border-color:#9db9a7;box-shadow:0 0 0 3px var(--soft)}
.btn{display:inline-flex;align-items:center;justify-content:center;border:0;border-radius:9px;padding:10px 18px;background:var(--accent);color:#fff;font:inherit;font-size:14px;text-decoration:none;cursor:pointer}
.btn:hover{filter:brightness(1.06)}
.notice{margin:14px 0 0;color:#a3432d;font-size:13px}
.bar{display:flex;align-items:center;justify-content:space-between;padding:18px 26px}
.mark{color:var(--ink);text-decoration:none;font-weight:700;letter-spacing:.14em;font-size:18px}
.quiet{color:var(--muted);text-decoration:none;font-size:13px}
.quiet:hover{color:var(--accent)}
.home{max-width:640px;margin:0 auto;padding:15vh 22px 60px;text-align:center}
.hero{margin:0 0 26px;font-size:46px;font-weight:650;letter-spacing:.14em}
.search{display:flex;align-items:center;gap:8px;padding:7px 8px 7px 20px;background:var(--card);border:1px solid var(--line);border-radius:999px;box-shadow:0 8px 30px rgba(28,50,37,.06)}
.search input{flex:1;min-width:0;border:0;outline:none;background:transparent;color:var(--ink);font:inherit;font-size:17px;padding:10px 0}
.search input::placeholder{color:#98a39c}
.search button{width:40px;height:40px;border:0;border-radius:50%;background:var(--accent);color:#fff;font-size:18px;cursor:pointer}
.search button:hover{filter:brightness(1.06)}
.tiles{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin:24px 0 0}
.tiles a{display:block;padding:10px 4px;border:1px solid var(--line);border-radius:10px;background:rgba(255,255,255,.55);text-decoration:none;font-size:13px;color:#46564c}
.tiles a:hover{background:var(--card);border-color:#b9cbbd}
.msg{max-width:420px;margin:18vh auto 0;padding:0 22px;text-align:center}
.msg h1{font-size:22px;margin:0 0 8px}
.msg p{color:var(--muted);margin:8px 0 20px}
.msg .code{font-size:12px;letter-spacing:.12em;margin:0 0 6px}
@media(max-width:480px){.hero{font-size:36px}.tiles{grid-template-columns:repeat(2,minmax(0,1fr))}.bar{padding:14px 18px}.home{padding-top:12vh}}
CSS;
}

function qy_page_top(string $title, string $bodyClass = ''): void
{
    $fullTitle = $title === '' ? QY_SITE : $title . ' · ' . QY_SITE;
    echo '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
        . '<meta name="viewport" content="width=device-width, initial-scale=1">'
        . '<meta name="robots" content="noindex,nofollow">'
        . '<meta name="referrer" content="no-referrer">'
        . '<title>' . qy_h($fullTitle) . '</title>'
        . '<style>' . qy_css() . '</style></head>'
        . '<body' . ($bodyClass !== '' ? ' class="' . qy_h($bodyClass) . '"' : '') . '>';
}

function qy_page_bottom(): void
{
    echo '</body></html>';
}

function qy_fail(int $status, string $message): void
{
    http_response_code($status);
    header('Content-Type: text/html; charset=utf-8');
    qy_page_top('无法打开');
    echo '<main class="msg"><p class="code">' . $status . '</p><h1>无法打开</h1><p>' . qy_h($message) . '</p>'
        . '<p><a class="btn" href="/">返回</a></p></main>';
    qy_page_bottom();
    exit;
}
