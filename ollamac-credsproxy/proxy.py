"""ollamac-credsproxy: the credential-keeping passthrough proxy for Ollama Cloud.

This container runs OUTSIDE the agent VM. The harness inside the VM points its
config's base_url at this proxy instead of straight at Ollama Cloud; the proxy
attaches the API key — held only in the container's environment — to every
request, and forwards everything else (method, path, query, headers, body)
unchanged, streaming the reply back as it arrives. The VM then holds no
secret: its ollama_config.json carries a placeholder "api_key", or the
optional proxy-only client token (PROXY_CLIENT_TOKEN).

Standard library only; the container starts it as `python -u proxy.py`.

Environment (only OLLAMA_API_KEY is required):

  OLLAMA_API_KEY          the Ollama Cloud key, attached as "Bearer" to every
                          request. Whatever the caller sent in Authorization
                          is dropped — the VM cannot smuggle a header through.
  OLLAMA_UPSTREAM_URL     where requests are forwarded, default
                          https://ollama.com.
  PROXY_PORT              the listen port, default 8080.
  PROXY_ALLOWED_PATHS     comma-separated allowlist of paths, default
                          /api/chat,/v1/messages. Anything else gets 403, so
                          the key can only be spent on inference endpoints.
  PROXY_CLIENT_TOKEN      when set, callers must send
                          "Authorization: Bearer <PROXY_CLIENT_TOKEN>" — the
                          VM can then hold this proxy-only, revocable token in
                          its config's api_key field instead of a dummy string.
  PROXY_UPSTREAM_TIMEOUT  upstream socket timeout in seconds, default 600
                          (the harness's own request timeout is 600 too).

Requests above a 64 MB body cap are refused (413). The /health endpoint (GET
or HEAD) is answered locally so the container healthcheck needs no token.
"""

from __future__ import annotations

import hmac
import http.client
import json
import os
import signal
import socket
import ssl
import sys
import threading
import time
import traceback
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

DEFAULT_UPSTREAM_URL = "https://ollama.com"
DEFAULT_PORT = "8080"
DEFAULT_ALLOWED_PATHS = "/api/chat,/v1/messages"
DEFAULT_TIMEOUT = "600"
MAX_BODY_BYTES = 64 * 1024 * 1024  # request bodies above this are refused (413)
STREAM_CHUNK = 16 * 1024

# Hop-by-hop headers are never forwarded in either direction; among them the
# three the proxy must rewrite itself on the way out: host, authorization and
# content-length. date/server are dropped so the proxy's own are not doubled.
HOP_BY_HOP = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade",
    "host", "authorization", "content-length", "date", "server",
})

_TLS_CONTEXT = None


def tls_context() -> ssl.SSLContext:
    """One shared default TLS context for upstream https connections."""
    global _TLS_CONTEXT
    if _TLS_CONTEXT is None:
        _TLS_CONTEXT = ssl.create_default_context()
    return _TLS_CONTEXT


class ConfigError(Exception):
    """The environment is missing or has a malformed setting; the proxy exits."""


class _RequestError(Exception):
    """A client request refused before the upstream is touched."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass
class Config:
    api_key: str
    upstream_scheme: str
    upstream_host: str
    upstream_port: int
    upstream_prefix: str  # the path part of the upstream URL ('' at the root)
    allowed_paths: frozenset
    client_token: str | None  # None: open mode, any reachable caller may use the key
    listen_port: int
    upstream_timeout: int

    @property
    def upstream_display(self) -> str:
        default = 443 if self.upstream_scheme == "https" else 80
        host = self.upstream_host if self.upstream_port == default else f"{self.upstream_host}:{self.upstream_port}"
        return f"{self.upstream_scheme}://{host}{self.upstream_prefix}"


def load_config(environ: dict | None = None) -> Config:
    """Read the environment into a Config; raise ConfigError with a plain note."""
    env = os.environ if environ is None else environ

    def setting(name: str, default: str | None) -> str | None:
        value = env.get(name)
        value = value.strip() if isinstance(value, str) else ""
        return value if value else default

    api_key = setting("OLLAMA_API_KEY", None)
    if not api_key:
        raise ConfigError("OLLAMA_API_KEY is not set: the proxy has no key to attach")

    upstream = setting("OLLAMA_UPSTREAM_URL", DEFAULT_UPSTREAM_URL)
    parts = urlsplit(upstream)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConfigError(f"OLLAMA_UPSTREAM_URL={upstream!r} needs a scheme and host, e.g. {DEFAULT_UPSTREAM_URL}")
    scheme, host = parts.scheme, parts.hostname
    port = parts.port or (443 if scheme == "https" else 80)
    prefix = "" if parts.path in ("", "/") else parts.path.rstrip("/")

    listen_port = setting("PROXY_PORT", DEFAULT_PORT)
    try:
        listen_port = int(listen_port)
    except ValueError:
        raise ConfigError(f"PROXY_PORT={listen_port!r} is not an integer") from None

    timeout = setting("PROXY_UPSTREAM_TIMEOUT", DEFAULT_TIMEOUT)
    try:
        timeout = int(timeout)
    except ValueError:
        raise ConfigError(f"PROXY_UPSTREAM_TIMEOUT={timeout!r} is not an integer") from None
    if timeout < 1:
        raise ConfigError(f"PROXY_UPSTREAM_TIMEOUT={timeout} must be at least 1 second")

    raw_paths = setting("PROXY_ALLOWED_PATHS", DEFAULT_ALLOWED_PATHS)
    paths = [p for p in (s.strip() for s in raw_paths.split(",")) if p]
    if not paths:
        raise ConfigError("PROXY_ALLOWED_PATHS is empty: the proxy would forward nothing")
    bad = [p for p in paths if not p.startswith("/")]
    if bad:
        raise ConfigError(f'PROXY_ALLOWED_PATHS entries must start with "/": {", ".join(bad)}')

    return Config(
        api_key=api_key,
        upstream_scheme=scheme,
        upstream_host=host,
        upstream_port=port,
        upstream_prefix=prefix,
        allowed_paths=frozenset(paths),
        client_token=setting("PROXY_CLIENT_TOKEN", None),
        listen_port=listen_port,
        upstream_timeout=timeout,
    )


def make_handler(config: Config) -> type[BaseHTTPRequestHandler]:
    """Bind a Config to a fresh Handler class — one per server (tests make several)."""

    class Handler(PassthroughHandler):
        pass

    Handler.config = config
    return Handler


class PassthroughHandler(BaseHTTPRequestHandler):
    """Relay one request: check it against the allowlist and client token, add
    the key, send it upstream, and stream the reply back as it arrives."""

    config: Config | None = None
    protocol_version = "HTTP/1.1"
    server_version = "ollamac-credsproxy/1.0"
    # A client socket idle longer than this is closed by the socket timeout
    # (which http.server's handle_one_request turns into a clean connection close).
    timeout = 900

    def do_GET(self): self._forward()
    def do_POST(self): self._forward()
    def do_HEAD(self): self._forward()
    def do_PUT(self): self._forward()
    def do_DELETE(self): self._forward()
    def do_PATCH(self): self._forward()
    def do_OPTIONS(self): self._forward()

    def log_message(self, format, *args):
        sys.stderr.write(f"{self.log_date_time_string()} {format % args}\n")

    def _forward(self):
        started = time.monotonic()
        path = self.path
        status = "-"
        sent = 0
        conn = None
        self._headers_sent = False
        try:
            path_only = path.split("?", 1)[0]
            if path_only == "/health" and self.command in ("GET", "HEAD"):
                status = 200
                sent = self._send_health()
                return
            if path_only not in self.config.allowed_paths:
                status = 403
                self._send_json_error(403, f"credsproxy: path {path_only} is not in this proxy's allowlist")
                return
            if self.config.client_token and not self._token_ok():
                status = 401
                self._send_json_error(401, "credsproxy: missing or wrong client token"
                                          " (expected Authorization: Bearer <PROXY_CLIENT_TOKEN>)")
                return

            body = self._read_body()
            config = self.config
            upstream_path = (
                f"{config.upstream_prefix.rstrip('/')}/{path.lstrip('/')}" if config.upstream_prefix else path
            )
            conn = self._upstream_connection()
            try:
                conn.request(self.command, upstream_path, body=body, headers=self._upstream_headers())
                response = conn.getresponse()
            except (socket.timeout, TimeoutError):
                status = 504
                self._send_json_error(504, "credsproxy: the upstream timed out")
                return
            except (OSError, http.client.HTTPException) as e:
                status = 502
                self._send_json_error(502, f"credsproxy: could not reach the upstream: {_brief(e)}")
                return

            status = response.status
            sent = self._relay(response)
        except _RequestError as e:
            status = e.status
            self._send_json_error(e.status, e.message)
        except Exception:
            # Unexpected: leave the client a JSON error when the reply has not
            # started (one that has is abandoned and the socket just closed).
            status = 500
            if self._headers_sent:
                sys.stderr.write(traceback.format_exc())
            else:
                self._send_json_error(500, "credsproxy: internal proxy error (see the container log)")
        finally:
            if conn is not None:
                conn.close()
            elapsed = time.monotonic() - started
            sys.stderr.write(
                f"{self.log_date_time_string()} {self.client_address[0]} {self.command} {path}"
                f" -> {status} ({sent} bytes out, {elapsed:.1f}s)\n"
            )

    def _token_ok(self) -> bool:
        header = self.headers.get("Authorization") or ""
        scheme, _, value = header.partition(" ")
        if scheme.lower() != "bearer":
            return False
        return hmac.compare_digest(value.strip(), self.config.client_token)

    def _read_body(self) -> bytes:
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            return self._read_chunked_body()
        raw = self.headers.get("Content-Length")
        if raw is None:
            return b""
        try:
            length = int(raw)
        except ValueError:
            raise _RequestError(400, "credsproxy: Content-Length is not an integer") from None
        if length < 0:
            raise _RequestError(400, "credsproxy: Content-Length is negative")
        if length > MAX_BODY_BYTES:
            raise _RequestError(413, f"credsproxy: request body is above the {MAX_BODY_BYTES} byte cap")
        return self._read_exact(length)

    def _read_exact(self, length: int) -> bytes:
        chunks, remaining = [], length
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise _RequestError(400, "credsproxy: the request body ended early")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _read_chunked_body(self) -> bytes:
        chunks, total = [], 0
        while True:
            line = self.rfile.readline(1024)
            try:
                size = int(line.split(b";", 1)[0].strip(), 16)
            except ValueError:
                raise _RequestError(400, "credsproxy: malformed chunked request body") from None
            if size > MAX_BODY_BYTES - total:
                raise _RequestError(413, f"credsproxy: request body is above the {MAX_BODY_BYTES} byte cap")
            if size == 0:
                while self.rfile.readline(1024) not in (b"\r\n", b"\n", b""):
                    pass  # consume and discard trailers until the blank line
                return b"".join(chunks)
            chunks.append(self._read_exact(size))
            total += size
            self.rfile.readline(1024)  # the CRLF that follows each chunk

    def _upstream_connection(self) -> http.client.HTTPConnection:
        config = self.config
        if config.upstream_scheme == "https":
            return http.client.HTTPSConnection(
                config.upstream_host, config.upstream_port,
                timeout=config.upstream_timeout, context=tls_context(),
            )
        return http.client.HTTPConnection(
            config.upstream_host, config.upstream_port, timeout=config.upstream_timeout
        )

    def _upstream_headers(self) -> dict:
        headers = {
            name: value
            for name, value in self.headers.items()
            if name.lower() not in HOP_BY_HOP
        }
        headers["Authorization"] = f"Bearer {self.config.api_key}"
        return headers

    def _relay(self, response: http.client.HTTPResponse) -> int:
        """Send the upstream reply's status and headers, then stream its body back.

        Bodies with a declared length are copied length-delimited; bodies
        without one (Ollama's NDJSON stream) are forwarded chunk by chunk the
        moment they arrive and delimited to the caller by closing the socket.
        """
        headers = [(n, v) for n, v in response.getheaders() if n.lower() not in HOP_BY_HOP]
        length = response.getheader("Content-Length")
        no_body = response.status in (204, 304) or 100 <= response.status < 200
        head_request = self.command == "HEAD"

        self.send_response(response.status, response.reason)
        for name, value in headers:
            self.send_header(name, value)
        if not no_body and not head_request and length is None:
            self.send_header("Connection", "close")
        self.end_headers()
        self._headers_sent = True
        if no_body or head_request:
            return 0

        sent = 0
        try:
            if length is not None:
                remaining = int(length)
                while remaining > 0:
                    chunk = response.read(min(remaining, STREAM_CHUNK))
                    if not chunk:
                        break  # upstream ended early: the caller sees a short body
                    self.wfile.write(chunk)
                    sent += len(chunk)
                    remaining -= len(chunk)
            else:
                while True:
                    chunk = response.read(STREAM_CHUNK)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    self.wfile.flush()
                    sent += len(chunk)
        except (BrokenPipeError, ConnectionResetError, socket.timeout):
            pass  # the caller went away mid-stream: stop, the socket closes behind us
        except (OSError, http.client.HTTPException) as e:
            sys.stderr.write(
                f"{self.log_date_time_string()} {self.command} {self.path}: stream failed: {_brief(e)}\n"
            )
        return sent

    def _send_health(self) -> int:
        body = b"ok\n"
        self.send_response(200, "OK")
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self._headers_sent = True
        if self.command != "HEAD":
            self.wfile.write(body)
        return len(body)

    def _send_json_error(self, status: int, message: str) -> None:
        if getattr(self, "_headers_sent", False):
            self.close_connection = True  # the reply already started; close instead
            return
        body = json.dumps({"error": message}).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self._headers_sent = True
        try:
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


def make_server(config: Config, host: str = "0.0.0.0", port: int | None = None) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(
        (host, config.listen_port if port is None else port), make_handler(config)
    )


def _brief(error: BaseException) -> str:
    text = str(error).strip() or error.__class__.__name__
    return text if len(text) <= 200 else text[:197] + "..."


def main() -> None:
    try:
        config = load_config()
    except ConfigError as e:
        sys.exit(str(e))
    server = make_server(config)

    def _stop(signum, frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    mode = "client-token" if config.client_token else "open"
    paths = ", ".join(sorted(config.allowed_paths))
    sys.stderr.write(
        f"ollamac-credsproxy listening on 0.0.0.0:{config.listen_port} (mode {mode}),"
        f" forwarding to {config.upstream_display}, allowlist: {paths}\n"
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
