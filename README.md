# Hostroxy Secure HTTPS Proxy

This project implements a split proxy solution that can run entirely on a constrained HTTPS-only PHP hosting provider while offering a local async SOCKS5 proxy client. The transport hides inside ordinary HTTPS traffic and establishes a layered security handshake before tunnelling TCP or UDP streams.

## Layout

- `server/` – PHP Apache-compatible proxy service
  - `public/` – endpoints (`handshake.php`, `create_connection.php`, `send.php`, `receive.php`, `close_connection.php`)
  - `lib/` – helpers: logging, cryptography, queue/session storage
  - `storage/` – file-backed session and queue stores (requires write access)
- `client/` – Python 3.10+ async client with SOCKS5 frontend
  - `proxy_client.py` – handshake, channel management, streaming
  - `socks.py` – SOCKS5 TCP/UDP adapter
  - `http_client.py` – lightweight HTTPS client and keep-alive helper
  - `crypto.py` – RSA/AES helpers used by the protocol

## Secure Handshake Overview

1. **Stealth detection** – The client submits a nonce/timestamp pair with an HMAC-style flag (`Crypto::computeFlag`). Normal visitors never send a valid flag, so the server returns a 404-style response.
2. **RSA bootstrap** – After validation the server generates a fresh RSA key pair and stores it in a short-lived session file. The PEM public key is wrapped with AES-256-GCM using the shared password and a random envelope nonce before it is returned to the client.
3. **Connection setup** – The client decrypts the envelope, loads the RSA public key and creates a channel-specific AES key. Connection metadata plus the AES key are RSA-encrypted (OAEP) and posted to `create_connection.php`. Each connection maintains a filesystem queue for upstream payloads.
4. **Data encryption** – Large payloads move with AES-256-GCM derived keys (`c2s`, `s2c`) to avoid RSA size limits. Upstream POSTs carry encrypted message batches; downstream data is streamed through an SSE channel that stays open to minimise TLS handshakes. All events are AES-encrypted before delivery.

## PHP Server Deployment

1. Copy the contents of `server/public` into the document root of the PHP host (port 443 via HTTPS). Ensure `server/lib`, `server/storage`, and `server/logs` are also uploaded outside the web root or adjust `config.php` paths accordingly.
2. Grant the PHP worker write access to `server/storage` and `server/logs`. The proxy stores session metadata and queues per connection inside these directories.
3. Set the shared secret securely (for example via `HOSTROXY_SHARED_SECRET` environment variable). Update other tunables in `server/config.php` as needed.
4. Enable long execution timeouts if your hosting allows it. The code gracefully handles lower limits by pushing timeout handling back to the client.
5. Access control: without a valid flag the endpoints answer with generic 404 responses, so casual scanners will not detect the proxy.
6. If you host locally or need more concurrency than `php -S` offers, run the bundled Node bridge (`server/server.js`). This wrapper executes the PHP scripts through `php-cgi` and properly streams SSE responses.

```bash
HOSTROXY_PHP_BIN=/path/to/php-cgi HOSTROXY_PORT=82 node server/server.js
```

### PHP Runtime Notes

- The proxy relies solely on built-in OpenSSL functions (RSA + AES-GCM) and standard PHP streams.
- `receive.php` uses Server-Sent Events. Ensure output buffering is disabled or appropriately configured on the hosting platform (e.g., Apache `mod_php`, PHP-FPM, LiteSpeed all handled by the `close()` helper and flush calls).
- Logging is JSON lines in `server/logs/server.log` and intentionally excludes sensitive data.

## Python Client Usage

### Requirements

- Python 3.10+
- Install dependencies: `pip install -r client/requirements.txt`

### Running the client

```bash
# Against production HTTPS endpoint
python -m client --base-url https://your-hosted-domain --secret YOUR_SHARED_SECRET

# Local development against plain HTTP (e.g., php -S localhost:8080)
python -m client --base-url http://127.0.0.1:8080 --secret YOUR_SHARED_SECRET
```

Environment variables (see `client/config.py`) can also configure the client:

- `HOSTROXY_BASE_URL` – HTTPS endpoint that serves the PHP files.
- `HOSTROXY_SHARED_SECRET` – password shared with the server.
- `HOSTROXY_SOCKS_PORT` – local SOCKS5 port (default `1080`).
- `HOSTROXY_KEEPALIVE` – set to `0` to disable persistent sender connection.
- `HOSTROXY_TLS_SKIP_VERIFY` – set to `1` to skip TLS validation (development only).

When the client starts it brings up a local SOCKS5 proxy on `127.0.0.1:<port>`. Point any SOCKS-aware application to this proxy and traffic will route through the HTTPS tunnel.

### UDP Support Caveat

UDP frames are supported through the SOCKS5 UDP associate flow. The first datagram defines the remote target; subsequent datagrams must use the same host/port pair (a limitation imposed by the constrained PHP backend).

## Operational Flow

1. SOCKS client connects locally → Python client opens/maintains HTTPS sessions.
2. Upstream TCP/UDP payloads are AES-wrapped and batched (`send.php`), queued server-side, and flushed into the target socket by the persistent SSE worker.
3. Downstream data flows back over the SSE channel, encrypted per chunk, and is written to the local SOCKS socket.
4. Connection shutdown uses `/close_connection.php` and automatic cleanup to remove queue files.

## Debugging & Logs

- PHP server logs: `server/logs/server.log` (JSON entries describing handshake/connection lifecycle and warnings).
- Python client logs are colourised and include connection IDs plus fallback notices when keep-alive is not usable.
- Storage defaults to `server/storage` within this repo. Override with `HOSTROXY_STORAGE_PATH` for shared hosting setups. Enable verbose JSON responses for debugging by setting `HOSTROXY_DEBUG=1` on the server.
- Use `flush.php` to reset state (sessions, connection queues, logs). POST a JSON body that includes the shared-secret flag just like the handshake:

```bash
nonce=$(python - <<'PY'
import base64,os
print(base64.b64encode(os.urandom(16)).decode())
PY
)
ts=$(date +%s)
flag=$(python - <<'PY'
import base64,hashlib,hmac,os,sys
secret = os.environ.get('HOSTROXY_SHARED_SECRET','change-me')
nonce = sys.argv[1]
ts = sys.argv[2]
salt = hashlib.sha256((secret+ts).encode()).digest()
digest = hmac.new(salt, f"{nonce}:{ts}".encode(), hashlib.sha256).digest()
print(base64.b64encode(digest).decode())
PY
"$nonce" "$ts")
curl -X POST https://your-host/flush.php \
  -H 'Content-Type: application/json' \
  -d '{"nonce":"'$nonce'","timestamp":'$ts',"flag":"'$flag'","confirm":"flush"}'
```

## Next Steps & Hardening Ideas

- Introduce rotating session cleanup scripts to prune stale queue/session files on long-running hosts.
- Consider padding or traffic obfuscation on the HTTP layer to mimic common SSE/chat traffic patterns.
- Extend UDP handling to support per-packet destination switching by embedding metadata in upstream messages (requires server changes).
- Add optional mutual TLS or further key derivation (e.g., HKDF) if the hosting environment allows custom certificates.

## Disclaimer

This code aims to model a tunnel that fits within restrictive shared hosting constraints. Always confirm that running a proxy is allowed under your provider's terms of service and local regulations.
