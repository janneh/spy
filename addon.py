"""mitmproxy addon for spy - formatted HTTPS/WSS traffic inspection."""

import json
import os
import subprocess
import sys
import traceback
from datetime import datetime

from mitmproxy import http


# ANSI colors
GREEN = "\033[32m"
BLUE = "\033[34m"
YELLOW = "\033[33m"
RED = "\033[31m"
CYAN = "\033[36m"
DIM = "\033[2m"
BOLD = "\033[1m"
RESET = "\033[0m"

MAX_BODY = int(os.environ.get("SPY_MAX_BODY", 50000))
JSON_MODE = os.environ.get("SPY_JSON", "0") == "1"
APP_FILTER = os.environ.get("SPY_APP", "").lower()


def _timestamp():
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]


def _resolve_process(flow: http.HTTPFlow) -> str:
    """Resolve the process name that owns the client connection via lsof."""
    try:
        peername = flow.client_conn.peername
        if not peername:
            return ""
        host, port = peername
        # Look for the process that has this specific local port open
        result = subprocess.run(
            ["lsof", "-n", "-P", "-i", f"TCP@{host}:{port}"],
            capture_output=True, text=True, timeout=2,
        )
        # Parse lsof output — skip header, find the process that isn't mitmdump
        for line in result.stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 1 and "mitm" not in parts[0].lower() and "python" not in parts[0].lower():
                return parts[0]
        return ""
    except Exception:
        return ""


# Cache to avoid repeated lsof calls for the same connection
_process_cache: dict = {}


def _get_process(flow: http.HTTPFlow) -> str:
    key = flow.client_conn.peername
    if key not in _process_cache:
        _process_cache[key] = _resolve_process(flow)
    return _process_cache[key]


def _should_show(flow: http.HTTPFlow) -> bool:
    """Check if flow matches the app filter."""
    if not APP_FILTER:
        return True
    process = _get_process(flow).lower()
    return APP_FILTER in process


def _format_body(content: bytes | None, content_type: str) -> str:
    if not content:
        return ""
    if len(content) > MAX_BODY:
        truncated = content[:MAX_BODY]
        suffix = f"\n... truncated ({len(content)} bytes total)"
    else:
        truncated = content
        suffix = ""

    ct = content_type.lower() if content_type else ""

    if "json" in ct:
        try:
            parsed = json.loads(truncated)
            return json.dumps(parsed, indent=2, ensure_ascii=False) + suffix
        except (json.JSONDecodeError, UnicodeDecodeError):
            pass

    if any(t in ct for t in ("text", "xml", "html", "javascript", "css", "urlencoded")):
        try:
            return truncated.decode("utf-8", errors="replace") + suffix
        except Exception:
            pass

    return f"<binary {len(content)} bytes>"


def _format_headers(headers) -> dict:
    return dict(headers)


def _print_separator():
    if not JSON_MODE:
        print(f"{DIM}{'─' * 80}{RESET}", file=sys.stderr)


def _out(*args, **kwargs):
    """Print to stderr and flush — mitmproxy can capture/suppress stdout."""
    if JSON_MODE:
        print(*args, **kwargs)
        sys.stdout.flush()
    else:
        kwargs.setdefault("file", sys.stderr)
        print(*args, **kwargs)
        sys.stderr.flush()


class SpyAddon:
    def request(self, flow: http.HTTPFlow):
        try:
            if not _should_show(flow):
                return
            req = flow.request
            content_type = req.headers.get("content-type", "")
            body = _format_body(req.content, content_type)
            process = _get_process(flow)

            if JSON_MODE:
                obj = {
                    "type": "request",
                    "timestamp": _timestamp(),
                    "method": req.method,
                    "url": req.pretty_url,
                    "headers": _format_headers(req.headers),
                }
                if body:
                    obj["body"] = body
                if process:
                    obj["process"] = process
                _out(json.dumps(obj))
            else:
                _print_separator()
                proc_tag = f"  {CYAN}[{process}]{RESET}" if process else ""
                _out(f"{GREEN}{BOLD}>>> {req.method} {req.pretty_url}{RESET}{proc_tag}  {DIM}{_timestamp()}{RESET}")
                for name, value in req.headers.items():
                    _out(f"  {DIM}{name}: {value}{RESET}")
                if body:
                    _out(f"{GREEN}{body}{RESET}")
        except Exception:
            traceback.print_exc(file=sys.stderr)

    def response(self, flow: http.HTTPFlow):
        try:
            if not _should_show(flow):
                return
            resp = flow.response
            if resp is None:
                return
            req = flow.request
            content_type = resp.headers.get("content-type", "")
            body = _format_body(resp.content, content_type)
            status = resp.status_code
            is_error = status >= 400
            process = _get_process(flow)

            if JSON_MODE:
                obj = {
                    "type": "response",
                    "timestamp": _timestamp(),
                    "status": status,
                    "url": req.pretty_url,
                    "headers": _format_headers(resp.headers),
                }
                if body:
                    obj["body"] = body
                if process:
                    obj["process"] = process
                _out(json.dumps(obj))
            else:
                color = RED if is_error else BLUE
                proc_tag = f"  {CYAN}[{process}]{RESET}" if process else ""
                _out(f"{color}{BOLD}<<< {status} {resp.reason} {RESET}{DIM}{req.pretty_url}{RESET}{proc_tag}  {DIM}{_timestamp()}{RESET}")
                for name, value in resp.headers.items():
                    _out(f"  {DIM}{name}: {value}{RESET}")
                if body:
                    _out(f"{color}{body}{RESET}")
                _out()
        except Exception:
            traceback.print_exc(file=sys.stderr)

    def websocket_message(self, flow: http.HTTPFlow):
        try:
            if not _should_show(flow):
                return
            assert flow.websocket is not None
            msg = flow.websocket.messages[-1]
            is_from_client = msg.from_client
            direction = "client >>> server" if is_from_client else "server >>> client"
            content = msg.text if msg.is_text else f"<binary {len(msg.content)} bytes>"
            process = _get_process(flow)

            if len(content) > MAX_BODY:
                content = content[:MAX_BODY] + f"\n... truncated ({len(content)} bytes total)"

            if JSON_MODE:
                obj = {
                    "type": "websocket",
                    "timestamp": _timestamp(),
                    "url": flow.request.pretty_url,
                    "direction": "client_to_server" if is_from_client else "server_to_client",
                    "content": content,
                }
                if process:
                    obj["process"] = process
                _out(json.dumps(obj))
            else:
                _print_separator()
                proc_tag = f"  {CYAN}[{process}]{RESET}" if process else ""
                _out(f"{YELLOW}{BOLD}WS {direction}{RESET}  {DIM}{flow.request.pretty_url}{RESET}{proc_tag}  {DIM}{_timestamp()}{RESET}")
                _out(f"{YELLOW}{content}{RESET}")
                _out()
        except Exception:
            traceback.print_exc(file=sys.stderr)


addons = [SpyAddon()]
