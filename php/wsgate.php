<?php
declare(strict_types=1);

function qy_ws_sse_emit(string $event, array $data): void
{
    echo 'event: ' . $event . "\ndata: " . json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . "\n\n";
    @flush();
}

function qy_ws_parse_target(string $url): ?array
{
    $parts = parse_url($url);
    if (!is_array($parts) || empty($parts['host'])) {
        return null;
    }
    $scheme = strtolower((string)($parts['scheme'] ?? ''));
    if ($scheme === 'http') {
        $scheme = 'ws';
    } elseif ($scheme === 'https') {
        $scheme = 'wss';
    }
    if ($scheme !== 'ws' && $scheme !== 'wss') {
        return null;
    }
    $host = strtolower((string)$parts['host']);
    if (str_ends_with($host, '.' . QY_BASE_HOST)) {
        $decodedHost = qy_parse_subdomain_host($host);
        if ($decodedHost !== null) {
            $host = $decodedHost['host'];
        }
    }
    $port = $scheme === 'wss' ? 443 : 80;
    if (isset($parts['port'])) {
        $port = (int)$parts['port'];
    }
    $path = (string)($parts['path'] ?? '/');
    if ($path === '') {
        $path = '/';
    }
    if (isset($parts['query'])) {
        $path .= '?' . $parts['query'];
    }
    $httpScheme = $scheme === 'wss' ? 'https' : 'http';
    $raw = $httpScheme . '://' . $host . ($port === ($scheme === 'wss' ? 443 : 80) ? '' : ':' . $port) . $path;
    $target = qy_validate_target($raw);
    if ($target === null) {
        return null;
    }
    return [
        'host' => (string)$target['host'],
        'ip' => (string)$target['ip'],
        'port' => $port,
        'path' => $path,
        'tls' => $scheme === 'wss',
        'origin' => $httpScheme . '://' . $host,
        'target' => $target,
    ];
}

function qy_ws_frame(string $payload, int $opcode): string
{
    $length = strlen($payload);
    $header = chr(0x80 | $opcode);
    if ($length <= 125) {
        $header .= chr(0x80 | $length);
    } elseif ($length <= 65535) {
        $header .= chr(0x80 | 126) . pack('n', $length);
    } else {
        $header .= chr(0x80 | 127) . pack('NN', 0, $length);
    }
    $mask = random_bytes(4);
    $masked = '';
    for ($i = 0; $i < $length; $i++) {
        $masked .= $payload[$i] ^ $mask[$i % 4];
    }
    return $header . $mask . $masked;
}

function qy_ws_write_all($sock, string $data): bool
{
    $length = strlen($data);
    $offset = 0;
    while ($offset < $length) {
        $written = @fwrite($sock, substr($data, $offset));
        if ($written === false || $written === 0) {
            return false;
        }
        $offset += $written;
    }
    return true;
}

function qy_ws_take_frame(string &$buffer): ?array
{
    if (strlen($buffer) < 2) {
        return null;
    }
    $first = ord($buffer[0]);
    $second = ord($buffer[1]);
    $fin = ($first & 0x80) !== 0;
    $opcode = $first & 0x0f;
    $masked = ($second & 0x80) !== 0;
    $length = $second & 0x7f;
    $offset = 2;
    if ($length === 126) {
        if (strlen($buffer) < 4) {
            return null;
        }
        $length = (int)unpack('n', substr($buffer, 2, 2))[1];
        $offset = 4;
    } elseif ($length === 127) {
        if (strlen($buffer) < 10) {
            return null;
        }
        $parts = unpack('Nhi/Nlo', substr($buffer, 2, 8));
        $length = ((int)$parts['hi'] << 32) | (int)$parts['lo'];
        $offset = 10;
    }
    $mask = '';
    if ($masked) {
        if (strlen($buffer) < $offset + 4) {
            return null;
        }
        $mask = substr($buffer, $offset, 4);
        $offset += 4;
    }
    if ($length < 0 || $length > 16 * 1024 * 1024) {
        $buffer = '';
        return ['fin' => true, 'opcode' => 8, 'payload' => pack('n', 1009)];
    }
    if (strlen($buffer) < $offset + $length) {
        return null;
    }
    $payload = substr($buffer, $offset, $length);
    $buffer = substr($buffer, $offset + $length);
    if ($masked) {
        $maskedPayload = '';
        for ($i = 0; $i < $length; $i++) {
            $maskedPayload .= $payload[$i] ^ $mask[$i % 4];
        }
        $payload = $maskedPayload;
    }
    return ['fin' => $fin, 'opcode' => $opcode, 'payload' => $payload];
}

function qy_ws_emit_message(int $opcode, string $payload): void
{
    qy_ws_sse_emit('qymessage', [
        'type' => $opcode === 1 ? 'text' : 'binary',
        'b64' => base64_encode($payload),
    ]);
}

function qy_ws_sse(): void
{
    $id = (string)($_GET['id'] ?? '');
    if (!preg_match('/^[a-f0-9]{16,64}$/', $id)) {
        qy_fail(400, '连接 id 无效。');
    }
    $target = qy_ws_parse_target((string)($_GET['url'] ?? ''));
    if ($target === null) {
        qy_fail(400, 'WebSocket 地址无法访问。');
    }
    $protocols = [];
    $protocolRaw = (string)($_GET['protocols'] ?? '');
    if ($protocolRaw !== '') {
        $decodedProtocols = json_decode($protocolRaw, true);
        if (is_array($decodedProtocols)) {
            foreach ($decodedProtocols as $p) {
                if (is_string($p) && preg_match('/^[!#$%&\'*+\-.^_`|~0-9A-Za-z]+$/', $p)) {
                    $protocols[] = $p;
                }
            }
        }
    }

    qy_touch_session();
    session_write_close();
    @set_time_limit(0);
    while (ob_get_level() > 0) {
        @ob_end_clean();
    }
    header('Content-Type: text/event-stream; charset=utf-8');
    header('Cache-Control: no-cache');
    header('X-Accel-Buffering: no');
    echo ": connected\n\n";
    @flush();

    $context = stream_context_create([
        'ssl' => [
            'SNI_enabled' => true,
            'peer_name' => $target['host'],
            'verify_peer' => true,
            'verify_peer_name' => true,
        ],
    ]);
    $remote = ($target['tls'] ? 'tls://' : 'tcp://') . $target['ip'] . ':' . $target['port'];
    $sock = @stream_socket_client($remote, $errno, $errstr, 12, STREAM_CLIENT_CONNECT, $context);
    if (!is_resource($sock)) {
        qy_ws_sse_emit('qyerror', ['message' => '无法连接 WebSocket 目标: ' . $errstr]);
        exit;
    }

    $key = base64_encode(random_bytes(16));
    $hostHeader = $target['host'];
    if (($target['tls'] && $target['port'] !== 443) || (!$target['tls'] && $target['port'] !== 80)) {
        $hostHeader .= ':' . $target['port'];
    }
    $handshake = "GET " . $target['path'] . " HTTP/1.1\r\n"
        . "Host: " . $hostHeader . "\r\n"
        . "Upgrade: websocket\r\n"
        . "Connection: Upgrade\r\n"
        . "Sec-WebSocket-Key: " . $key . "\r\n"
        . "Sec-WebSocket-Version: 13\r\n"
        . "Origin: " . $target['origin'] . "\r\n"
        . "User-Agent: " . str_replace(["\r", "\n"], '', (string)($_SERVER['HTTP_USER_AGENT'] ?? 'Mozilla/5.0')) . "\r\n";
    if ($protocols) {
        $handshake .= 'Sec-WebSocket-Protocol: ' . implode(', ', $protocols) . "\r\n";
    }
    $cookieHeader = qy_cookie_header(qy_cookie_load(), $target['target']);
    if ($cookieHeader !== '') {
        $handshake .= 'Cookie: ' . str_replace(["\r", "\n"], '', $cookieHeader) . "\r\n";
    }
    $handshake .= "\r\n";
    if (!qy_ws_write_all($sock, $handshake)) {
        fclose($sock);
        qy_ws_sse_emit('qyerror', ['message' => '发送 WebSocket 握手失败']);
        exit;
    }

    stream_set_timeout($sock, 10);
    $response = '';
    while (strpos($response, "\r\n\r\n") === false && strlen($response) < 65536) {
        $line = @fgets($sock, 4096);
        if ($line === false) {
            break;
        }
        $response .= $line;
    }
    $headerEnd = strpos($response, "\r\n\r\n");
    if ($headerEnd === false) {
        fclose($sock);
        qy_ws_sse_emit('qyerror', ['message' => 'WebSocket 握手没有响应']);
        exit;
    }
    $head = substr($response, 0, $headerEnd);
    $headerLines = explode("\r\n", $head);
    if (!preg_match('~^HTTP/\S+\s+101\b~i', $headerLines[0] ?? '')) {
        fclose($sock);
        qy_ws_sse_emit('qyerror', ['message' => 'WebSocket 握手失败: ' . substr($headerLines[0] ?? '', 0, 200)]);
        exit;
    }
    $responseHeaders = [];
    for ($i = 1; $i < count($headerLines); $i++) {
        $colon = strpos($headerLines[$i], ':');
        if ($colon === false) {
            continue;
        }
        $n = strtolower(trim(substr($headerLines[$i], 0, $colon)));
        $v = trim(substr($headerLines[$i], $colon + 1));
        if ($n === 'set-cookie') {
            $responseHeaders['set-cookie'][] = $v;
        } else {
            $responseHeaders[$n] = $v;
        }
    }
    $expectAccept = base64_encode(sha1($key . '258EAFA5-E914-47DA-95CA-C5AB0DC85B11', true));
    if (($responseHeaders['sec-websocket-accept'] ?? '') !== $expectAccept) {
        fclose($sock);
        qy_ws_sse_emit('qyerror', ['message' => 'WebSocket 握手校验失败']);
        exit;
    }
    if (!empty($responseHeaders['set-cookie'])) {
        qy_cookie_update($responseHeaders['set-cookie'], $target['target']);
    }

    $readBuffer = substr($response, $headerEnd + 4);
    $fragmentOpcode = 0;
    $fragmentData = '';
    $queueFile = QY_DATA_DIR . '/wsq_' . $id . '.jsonl';
    $lastHeartbeat = time();
    stream_set_blocking($sock, false);
    qy_ws_sse_emit('qyopen', ['protocol' => (string)($responseHeaders['sec-websocket-protocol'] ?? '')]);

    $finished = false;
    while (!$finished && !connection_aborted()) {
        $read = [$sock];
        $write = null;
        $except = null;
        $changed = @stream_select($read, $write, $except, 0, 200000);
        if ($changed === false) {
            break;
        }
        if ($changed > 0) {
            $chunk = @fread($sock, 8192);
            if ($chunk === '' || $chunk === false) {
                if (feof($sock)) {
                    qy_ws_sse_emit('qyclose', ['code' => 1006, 'reason' => 'connection closed']);
                    $finished = true;
                    break;
                }
            } else {
                $readBuffer .= $chunk;
            }
            while (true) {
                $frame = qy_ws_take_frame($readBuffer);
                if ($frame === null) {
                    break;
                }
                $opcode = (int)$frame['opcode'];
                $payload = (string)$frame['payload'];
                $fin = (bool)$frame['fin'];
                if ($opcode === 9) {
                    qy_ws_write_all($sock, qy_ws_frame($payload, 10));
                    continue;
                }
                if ($opcode === 10) {
                    continue;
                }
                if ($opcode === 8) {
                    $code = strlen($payload) >= 2 ? (int)unpack('n', substr($payload, 0, 2))[1] : 1000;
                    $reason = strlen($payload) > 2 ? substr($payload, 2) : '';
                    qy_ws_write_all($sock, qy_ws_frame(substr($payload, 0, 2), 8));
                    qy_ws_sse_emit('qyclose', ['code' => $code, 'reason' => $reason]);
                    $finished = true;
                    break 2;
                }
                if ($opcode === 1 || $opcode === 2) {
                    if ($fin) {
                        qy_ws_emit_message($opcode, $payload);
                    } else {
                        $fragmentOpcode = $opcode;
                        $fragmentData = $payload;
                    }
                } elseif ($opcode === 0 && $fragmentOpcode !== 0) {
                    $fragmentData .= $payload;
                    if ($fin) {
                        qy_ws_emit_message($fragmentOpcode, $fragmentData);
                        $fragmentOpcode = 0;
                        $fragmentData = '';
                    }
                }
            }
            if ($finished) {
                break;
            }
        }

        if (is_file($queueFile)) {
            $fp = @fopen($queueFile, 'c+');
            if ($fp) {
                @flock($fp, LOCK_EX);
                $raw = stream_get_contents($fp);
                if ($raw !== false) {
                    ftruncate($fp, 0);
                }
                @flock($fp, LOCK_UN);
                fclose($fp);
                foreach (explode("\n", (string)$raw) as $line) {
                    if ($line === '') {
                        continue;
                    }
                    $item = json_decode($line, true);
                    if (!is_array($item)) {
                        continue;
                    }
                    $type = (string)($item['type'] ?? '');
                    if ($type === 'text' || $type === 'binary') {
                        $payload = base64_decode((string)($item['b64'] ?? ''), true);
                        if ($payload === false) {
                            continue;
                        }
                        if (!qy_ws_write_all($sock, qy_ws_frame($payload, $type === 'text' ? 1 : 2))) {
                            $finished = true;
                            break;
                        }
                    } elseif ($type === 'close') {
                        $code = (int)($item['code'] ?? 1000);
                        $reason = (string)($item['reason'] ?? '');
                        $payload = pack('n', $code) . $reason;
                        qy_ws_write_all($sock, qy_ws_frame($payload, 8));
                    }
                }
            }
        }
        if (time() - $lastHeartbeat >= 15) {
            echo ": ping\n\n";
            @flush();
            $lastHeartbeat = time();
        }
    }
    fclose($sock);
    @unlink($queueFile);
    exit;
}

function qy_ws_send(): void
{
    $id = (string)($_GET['id'] ?? '');
    if (!preg_match('/^[a-f0-9]{16,64}$/', $id)) {
        qy_fail(400, '连接 id 无效。');
    }
    $raw = (string)file_get_contents('php://input');
    $item = json_decode($raw, true);
    if (!is_array($item)) {
        qy_fail(400, '数据无效。');
    }
    $type = (string)($item['type'] ?? '');
    if ($type === 'text' || $type === 'binary') {
        $b64 = (string)($item['b64'] ?? '');
        if ($b64 === '' || base64_decode($b64, true) === false) {
            qy_fail(400, '数据无效。');
        }
        $line = json_encode(['type' => $type, 'b64' => $b64]);
    } elseif ($type === 'close') {
        $line = json_encode(['type' => 'close', 'code' => (int)($item['code'] ?? 1000), 'reason' => (string)($item['reason'] ?? '')]);
    } else {
        qy_fail(400, '数据无效。');
    }
    if (!is_string($line)) {
        qy_fail(400, '数据无效。');
    }
    $file = QY_DATA_DIR . '/wsq_' . $id . '.jsonl';
    @file_put_contents($file, $line . "\n", FILE_APPEND | LOCK_EX);
    header('Content-Type: application/json; charset=utf-8');
    echo '{"ok":true}';
    exit;
}
