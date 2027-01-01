# PHP port (experimental)

This directory is an experimental PHP implementation inspired by the upstream
WebVPN design (encode the target origin in a subdomain, keep path/query intact).
It includes WebSocket (SSE+POST bridge) and AST-rewritten inline/external
JavaScript, but is not guaranteed to be feature-parity with the Node/Rust
upstream.

The original project is `Stardust1001/WebVPN` (MIT). This fork keeps the
upstream licence and copyright notices.

## How it works

- `BASE_HOST` (set as `base_host` in `config.php`) is the portal host.
- A target origin is encoded into one DNS label:

  ```
  https://www.google.com/search?q=x
    -> https://<base32("s|www.google.com")>.<BASE_HOST>/search?q=x
  ```

  `s|` means HTTPS, `h|` means HTTP. The token is lowercase RFC4648 base32.
  Browser-relative URLs naturally stay on the same encoded subdomain.
- Nginx must rewrite unknown paths on `*.BASE_HOST` to `/read.php` (so that
  relative URLs and JS-generated paths hit the PHP proxy). The path `/read.php`
  itself is excluded to avoid a rewrite loop — it is the front controller.
- `read.php` reads the token from the Host header, validates the decoded origin
  with the same SSRF checks as the query-param mode, fetches the target and
  rewrites HTML/CSS links to encoded subdomains.
- A small in-page script (injected by `qy_rewrite_html`) intercepts
  fetch/XHR/window.open and clicks that were not rewritten by the server.
- The old `read.php?_p=<base64url>` mode is kept for backward compatibility and
  for the main portal; links inside fetched pages now use the subdomain form.

## Direct links

You can append the original URL after the portal, or use `?url=`:

```
https://page.yhl.kdns.fr/https://www.google.com/search?q=hello
https://page.yhl.kdns.fr/?url=https%3A%2F%2Fwww.google.com%2F
https://page.yhl.kdns.fr/?https://www.google.com/
https://page.yhl.kdns.fr/go.php?url=https://www.google.com/
```

After login these redirect (`302/303`) to the encoded subdomain URL. The path
form is handled by `go.php` (the main-host nginx rule) and `index.php` handles
`?url=`, `?u=` and the raw query form. If not logged in, the destination is
kept in the session and the browser continues there after login.

## Parallel downloads (Range)

Direct links whose URL path ends in `.zip`, `.7z`, `.rar`, `.tar`, `.gz`,
`.xz`, `.bz2`, `.zst`, `.iso`, `.exe`, `.msi`, `.dmg`, `.pkg`, `.apk`,
`.deb`, `.rpm` get `__qy_dl=1` appended and open a download-manager page.

- It uses the File System Access API (`showSaveFilePicker`, Chrome/Edge only)
  and N concurrent `fetch`es with `X-Qy-Range: bytes=start-end` (UI default: 8).
- The server forwards a single Range request (`X-Qy-Range` or standard Range),
  follows redirects internally, returns 206 with `Content-Range`, and adds CORS
  headers/OPTIONS handling for origins under `BASE_HOST`.
- Each worker is a hidden iframe at `https://<token>-<n>.<base>/.qy_worker`
  (served by `read.php` before any target fetch). The iframe is a separate
  frame site/top-level network context, so Chrome does not coalesce its HTTP/2
  connection with the parent. Parent and worker talk by `postMessage`
  (`fetch-range` → `fetch-result` with the ArrayBuffer transferred).
- This fixed the 40 KiB/s single-connection ceiling observed with parent-page
  fetches: 4 iframe workers reached ~181 KiB/s on one test, versus 30–52 KiB/s
  for four fetches from the top-level page. It also avoids cross-origin CORS
  on the range stream (the iframe fetches its own origin).
- Chunk size auto-shrinks for small files so concurrency is exercised in both
  small and large downloads (cap 4 MiB per range request).
- The page also has a "直接单连接下载" link to the same URL without the marker.

## Parallel page loading

For HTML navigation responses (`Sec-Fetch-Mode: navigate`) of at least 192 KiB,
the server stores the already-rewritten HTML under `QY_DATA_DIR/pages/` and
returns a small loader page instead of the whole document.

- The loader starts 8 hidden iframe workers on `<token>-0..7.<base>/.qy_worker`
  and fetches `/.qy_page_raw?id=...&start=...&end=...` in Range chunks (206,
  `Content-Range` checked) over those separate connections.
- After reassembling the HTML it parses it with `DOMParser` and prefetches up to
  24 static external scripts and stylesheet links (same proxy host family,
  non-module scripts only) with a new `fetch-url` worker message. Their
  `src`/`href` are replaced by same-origin Blob URLs before `document.write`.
  Dynamic resources and module scripts continue to load normally.
- If a worker path fails, the loader falls back to one full GET of
  `/.qy_page_raw?id=...` and then writes the document.
- `/.qy_page_raw` is login-protected, uses random 128-bit ids, supports Range
  206/`Content-Range`, and cached page files older than 10 minutes are cleaned
  opportunistically. `/.qy_worker` now also handles `fetch-url` (whole resource
  response) in addition to `fetch-range`.
- `Sec-Fetch-Mode: navigate` is required, so XHR/fetch HTML responses keep their
  normal rewritten-HTML behavior.

SSE (`text/event-stream`) is also streamed directly because it is not a
transformable MIME type. The in-page hook now also wraps `Worker`, `EventSource`
and `navigator.sendBeacon` URLs, and maps `ServiceWorkerContainer.register()`
URLs through `toP`. No custom service-worker interception is installed.

## WebSocket bridge (SSE + POST)

`window.WebSocket` is replaced with a polyfill that bridges a native page
WebSocket through PHP-FPM. It uses two authenticated same-origin endpoints on
the encoded subdomain:

- `GET /.qy_ws_sse?id=...&url=wss://...&protocols=...` — long-lived SSE stream;
  the server keeps a TCP/TLS WebSocket connection to the target and forwards
  text/binary/close events.
- `POST /.qy_ws_send?id=...` — appends a client message to a JSONL queue file
  in `/tmp`; the SSE worker drains it and writes masked client frames.

The polyfill supports `new WebSocket(url, protocols)`, `onopen/onmessage/onerror/onclose`,
`addEventListener`, text and binary messages, `binaryType`, `protocol`, `send()`
and `close()`. It does not implement native 101 Switching Protocols; Nginx
rejected `proxy_pass`/`include` in the panel's rewrite field, so this is an
HTTP-fallback bridge. Worker-scope WebSockets are not covered unless a Worker
uses the same polyfill.

## AST rewrite (acorn + upstream intercept.js)

- `qy_rewrite_html` injects a `self.webvpn` bootstrap (domain encoder plus
  page/source URLs) into each HTML page, then evaluates the upstream
  `public/intercept.js` source (`qy_full_intercept.js` on the main site) after
  the local hook. This installs `__window__`, `__location__`, `__self__` etc.
- Inline scripts and external JavaScript responses go through
  `qy_ast_rewrite()` in `core.php`. It calls
  `/usr/local/bin/node22 ast/ast_worker.cjs` (acorn 8.18 + magic-string 0.30)
  with `sourceType` = module/script and caches results under `QY_DATA_DIR/ast`.
  The helper is upstream's `astRewriteInJs` extracted verbatim.
- `/public/rewrite.wasm` on token subdomains is served from `qy_rewrite.wasm`;
  upstream intercept then provides `window.__rewrite_js__` for `eval`/`Function`.
- `astRewrite` is set to true in the bootstrap so the upstream runtime uses its
  AST path.

## Requirements

- PHP 8.1+ with curl, dom, mbstring, openssl, session (tested on PHP 8.2.4).
- Wildcard DNS `*.BASE_HOST -> server IP`.
- A TLS certificate covering `BASE_HOST` and `*.BASE_HOST` (wildcard needs
  DNS-01, e.g. certbot + Cloudflare DNS plugin).
- Nginx site rewrite (copy/adapt `rewrite.conf`):

  ```nginx
  if ($host ~* "\.page\.yhl\.kdns\.fr$") {
      rewrite ^/(?!read\.php$).*$ /read.php last;
  }
  ```

  (The rewrite runs before PHP and keeps the original `REQUEST_URI`.)

## Install

1. Copy `config.example.php` to `config.php`.
2. Put the hash from `php tools/hash-password.php 'your-password'` into the
   `password` field. Set `base_host` to your portal host.
3. Upload `core.php`, `read.php`, `index.php`, `go.php`, `logout.php`,
   `robots.txt` and `config.php` to the site root.
4. Apply `rewrite.conf` in the panel (or insert it in the server block).
5. Log in at `https://BASE_HOST/`, then open links; subdomain URLs are generated
   by the portal.

Never commit `config.php` or any session/cookie data. Data is stored under a
random directory in `/tmp` (sessions, cookie store, login throttle).

## Security behaviour (current)

- Single-user password login, PBKDF2-SHA256 310000 rounds.
- Session cookie is `.BASE_HOST` scoped, HttpOnly/Secure/SameSite=Lax, 30 days,
  and bound to the browser User-Agent.
- Limits failed logins: 8 per IP per 15 minutes.
- Only HTTP/HTTPS on ports 80/443; IPv4 public addresses only. Loopback, private,
  link-local, CGNAT and self addresses are rejected; DNS results are validated
  and pinned for the cURL request.
- HTML/CSS is rewritten server-side; HTML meta CSP is removed; integrity/ping
  attributes are stripped.
- 8 MiB cap for HTML/CSS/JS responses that need rewriting. Non-transformable
  responses (images, archives, octet-stream, JSON, etc.) are streamed straight
  through, preserving Content-Length / Content-Disposition; a 30 s low-speed
  guard replaces the old fixed total timeout.
- Chinese decoding is handled with mbstring; response charset is normalised.

## Limitations

- Native 101 WebSocket is still unavailable (the Nginx panel rejects
  proxy_pass/include); page `window.WebSocket` works through the SSE+POST bridge.
- Dynamic JS from uncommon API surfaces may still escape the proxy; the hook
  covers links, fetch/XHR, window.open, Worker, EventSource, sendBeacon and
  serviceWorker.register.
- Parallel page loading is navigation-only and only prefetches static external
  scripts/styles (max 24, no ES modules); dynamic subresources still use the
  browser's normal connection.
- Some sites block the datacenter IP (Google search CAPTCHA, Wikimedia 429).
- Host token label must be <= 63 chars (origin hostname roughly <= 38 bytes).
- No caching; no upstream plugins/media downloader.

## Tested (2026-12-30)

- `https://on6ho53xfztw633hnrss4y3pnu.page.yhl.kdns.fr/` (www.google.com):
  homepage 200, page links are encoded subdomain URLs; the "图片" link opens
  `/imghp?hl=zh-CN`.
- Search via portal -> Yahoo Search subdomain -> 200.
- GitHub / YouTube / example.com via gateway -> 200.
- SSRF tokens for 127.0.0.1, 169.254.169.254, 10.0.0.1, server IP -> 400.
- Unauthenticated subdomain -> 302 to `https://BASE_HOST/`.
- Logout clears `.BASE_HOST` cookie; subsequent subdomain -> 302.
- GitHub Ghidra release zip (569,712,708 bytes) now starts streaming as 200
  `application/octet-stream` with `Content-Disposition: attachment` instead of
  returning the old 413 cap error.
- Range 0-0 through the range-follow path -> 206 with
  `Content-Range: bytes 0-0/569712708` and CORS headers for a sibling subdomain.
- Wikimedia recentchange SSE endpoint streamed as `text/event-stream` (237 KB
  in an 8 second test).
- Chrome downloader fetch path, 4 rounds alternating 4 vs 8 concurrency
  (128 KiB per worker, variant subdomains, all 206): 4 workers mean ~42 KiB/s,
  8 workers mean ~72 KiB/s (~1.7x; medians 43 vs 61 KiB/s). Variance was high
  (8 workers 51-114 KiB/s); 8 was consistently faster but not linear.
- Iframe-worker end-to-end flow with a mock `showSaveFilePicker` and the 851 KiB
  jq release asset: 8 workers 11.78 s (27 ranges), 4 workers 14.68 s (16 ranges);
  ranges covered 0..871767 with 0 gaps/0 overlap, truncate/close called, first
  bytes matched Mach-O magic. 4 iframe workers measured ~181 KiB/s in one
  128 KiB/worker test, versus 30–52 KiB/s from direct parent fetch.
- WebSocket SSE bridge connected to `wss://echo.websocket.org/`: received the
  server greeting, echoed `hello-qy` text and binary `[1,2,255,0,65]`, and
  delivered `close:1000` (wasClean). In Chrome the polyfill returned
  `QyWebSocket`, received greeting + `hello-js`, and saw readyState 3 after close.
- AST integration on the Google page: 9 inline scripts contain
  `(this === self ? __self__ : this)`, 8 contain `__window__`;
  `__rewrite_js__('this; location.host')` returns
  `(this === globalThis ? __self__ : this); __location__.host`, and
  `new Function('return typeof __window__')()` returns `object`. Clicking the
  Google 图片 link still navigates correctly after the change.
- Parallel page loading on the Google page: navigation document 200 (loader),
  12 `/.qy_page_raw` requests all 206 from 8 variant origins; 4 external
  script/style fetches (200) were prefetched and the final DOM had 2 `blob:`
  script srcs and 2 `blob:` stylesheet hrefs. A direct 371,899-byte HTML GET
  took 12.94 s while the same cached page fetched with 8 parallel Range curls
  (371,858 bytes) took 3.35 s. The loader path remained functional after the
  switch; timing varies with the host link.
