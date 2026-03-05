# spy

HTTPS/WSS traffic inspector for macOS. Wraps [mitmproxy](https://mitmproxy.org/) with automatic system proxy management, color-coded output, and process-level filtering.

## Install

```bash
brew install mitmproxy
```

On first run, `spy` will:
1. Generate the mitmproxy CA certificate (if missing)
2. Trust it in the macOS system keychain (requires `sudo`)
3. Set the system HTTP/HTTPS proxy

## Quick Start

1. Start spy in one terminal:
   ```bash
   ./spy
   ```

2. It prints an `export` line — copy it and paste into a **new terminal** to route CLI tools through spy:
   ```bash
   export http_proxy=http://127.0.0.1:8080 https_proxy=http://127.0.0.1:8080 SSL_CERT_FILE=~/.mitmproxy/spy-ca-bundle.pem NODE_EXTRA_CA_CERTS=~/.mitmproxy/mitmproxy-ca-cert.pem
   ```

3. Make requests from that terminal — they show up in spy:
   ```bash
   curl https://httpbin.org/get
   ```

4. Press **Ctrl+C** in the spy terminal to stop. Proxy settings are automatically restored.

GUI apps (Safari, Slack, etc.) are captured automatically via the macOS system proxy — no env vars needed.

## Usage

```bash
./spy                              # Inspect all traffic (GUI + CLI)
./spy --app Safari                 # Only Safari traffic
./spy --app curl                   # Only curl traffic
./spy --filter "~d example.com"    # Only traffic to example.com
./spy --app Slack --filter "~d api.slack.com"  # Combine filters
./spy --json                       # Machine-readable JSON output
./spy --json | jq 'select(.type == "response")'  # Pipe to jq
./spy --no-proxy                   # CLI-only mode (no system proxy for GUI apps)
```

## Options

| Flag | Description |
|---|---|
| `--port PORT` | Proxy listen port (default: `8080`) |
| `--filter PATTERN` | mitmproxy [flow filter](https://docs.mitmproxy.org/stable/concepts-filters/) expression |
| `--app NAME` | Filter by process name (case-insensitive substring match) |
| `--json` | Output newline-delimited JSON objects |
| `--no-proxy` | Don't configure system proxy, just start the proxy server |
| `-h, --help` | Show help |

## Environment Variables

| Variable | Description |
|---|---|
| `SPY_MAX_BODY` | Max body bytes to display (default: `50000`) |

## Output Format

### Terminal (default)

```
──────────────────────────────────────────────
>>> GET https://api.example.com/data  [curl]  12:34:56.789
  accept: application/json
<<< 200 OK  https://api.example.com/data  [curl]  12:34:56.891
  content-type: application/json
{
  "hello": "world"
}
```

- **Green** — requests
- **Blue** — responses
- **Red** — error responses (4xx/5xx)
- **Yellow** — WebSocket messages
- **Cyan** — process name tags `[curl]`, `[Safari]`, etc.

### JSON mode (`--json`)

Each event is a single JSON line:

```json
{"type": "request", "timestamp": "12:34:56.789", "method": "GET", "url": "https://api.example.com/data", "headers": {...}, "process": "curl"}
{"type": "response", "timestamp": "12:34:56.891", "status": 200, "url": "https://api.example.com/data", "headers": {...}, "body": "{...}", "process": "curl"}
{"type": "websocket", "timestamp": "12:34:57.123", "url": "wss://ws.example.com", "direction": "server_to_client", "content": "hello", "process": "Safari"}
```

## How It Works

1. Starts `mitmdump` (mitmproxy's CLI) with a custom Python addon
2. Sets the macOS system proxy so all apps route through the local proxy
3. mitmproxy performs TLS interception using its trusted CA cert
4. The addon formats and displays request/response bodies and WebSocket frames
5. Process names are resolved via `lsof` on the client connection's source port

## CLI Tools & SSL

CLI tools don't use the macOS system proxy — they need env vars. `spy` prints the exact `export` command on startup. It includes:

- `http_proxy` / `https_proxy` — routes traffic through spy
- `SSL_CERT_FILE` — combined CA bundle (system CAs + mitmproxy CA) for Python, Ruby, and OpenSSL-based tools
- `NODE_EXTRA_CA_CERTS` — adds the mitmproxy CA to Node.js's built-in CA store

`spy` auto-generates `~/.mitmproxy/spy-ca-bundle.pem` on first run.

Unset when done:

```bash
unset http_proxy https_proxy SSL_CERT_FILE NODE_EXTRA_CA_CERTS
```

## Notes

- **App filtering** uses `lsof` to resolve which process owns each connection. This works for apps that respect the macOS system proxy or have proxy env vars set.
- The mitmproxy CA cert is stored at `~/.mitmproxy/mitmproxy-ca-cert.pem`.

## Filter Examples

mitmproxy flow filters work with `--filter`:

```bash
./spy --filter "~d api.github.com"        # Domain match
./spy --filter "~u /api/v2"               # URL path match
./spy --filter "~m POST"                  # HTTP method
./spy --filter "~c 500"                   # Status code
./spy --filter "~d example.com & ~m POST" # Combine with &
./spy --filter "~t json"                  # Content-type match
```

See [mitmproxy filter docs](https://docs.mitmproxy.org/stable/concepts-filters/) for the full syntax.
