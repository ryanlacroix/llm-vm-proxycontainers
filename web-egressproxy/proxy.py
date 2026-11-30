"""web-egressproxy: the egress-allowlist proxy for dependency fetching.

This container runs OUTSIDE the agent VM. Dependency tools inside the VM (pip,
npm, cargo, apt, curl) point their standard proxy environment at this proxy —
http_proxy/https_proxy=http://<gateway-host>:<PASSTHROUGH_PORT> — and the VM
keeps no other route to the internet: the nwfilter only ever lets it reach the
host gateway address, where this and the two creds proxies (ports 8080 and
8081) live. This container speaks the standard HTTP forward-proxy protocol its
callers already use, with no credentials injected and no secrets held; it
exists to bound where the VM's web traffic can go.

Three shapes are recognised:

  CONNECT host:443 HTTP/1.1   TLS tunnels (every https:// URL). The hostname
                              is checked against the allowlist, the proxy
                              resolves and connects itself, then raw bytes are
                              spliced in both directions. TLS stays end-to-end,
                              so the proxy sees nothing inside the tunnel —
                              which is also why the allowlist is hostname-scoped
                              and cannot be URL-scoped.
  GET http://host:80/...      Cleartext proxy-form requests (apt and friends),
                              forwarded to port 80 only, same allowlist.
  GET /health                 answered locally (the container healthcheck).

Requests to disallowed hostnames, to ports other than the above, to the VM
network's gateway addresses (the creds proxies live there; VM traffic to them
must bypass this proxy via no_proxy), and origin-form requests (callers not
configured as a proxy at all) are refused before the upstream is touched.
Refused CONNECTs get a plain-text 403 naming the hostname, so growing the
allowlist is one .env edit and `docker compose up -d`.

Standard library only; the container starts it as `python -u proxy.py`.

Environment (WEB_ALLOWED_HOSTS is required):

  WEB_ALLOWED_HOSTS         comma-separated hostnames the VM may reach, e.g.
                            "pypi.org,files.pythonhosted.org,registry.npmjs.org".
                            A leading dot also matches subdomains
                            (".huggingface.co" matches cdn-lfs.huggingface.co).
                            Matching is by hostname only; case and a trailing
                            dot in the requested hostname are ignored.
  WEB_REFUSED_HOSTS         comma-separated hostnames refused even if the
                            allowlist names them, with a "set no_proxy" hint.
                            Default: the two NAT gateway addresses the house
                            docs mention (192.168.122.1, 10.0.2.2).
  PROXY_CLIENT_TOKEN        when set, callers must send it as
                            "Proxy-Authorization: Bearer <token>" or Basic (the
                            standard proxy-authentication header); anything
                            else gets a 407 challenge. Unset: open mode — any
                            caller that can reach the proxy may use it.
  PROXY_PORT                the listen port, default 8080.
  PROXY_CONNECT_TIMEOUT     seconds to open one upstream connection, default 10.
  PROXY_TUNNEL_IDLE_TIMEOUT seconds a CONNECT tunnel may sit without a single
                            byte in either direction before it is closed,
                            default 600.
  PROXY_FORWARD_TIMEOUT     upstream socket timeout for cleartext requests,
                            default 600.

The proxy resolves hostnames on the host's own resolver and connects itself,
so a compromised VM cannot steer a connection at an address of its choice —
its CONNECT hostname is checked, and the address is whatever that name means
here. TLS certificate validation stays with the two end points; a
URL-inspecting proxy would have to MITM the tunnel with its own CA inside the
VM and forfeit exactly that.
"""

from __future__ import annotations

import base64
import hmac
import http.client
import json
import os
import re
import select
import signal
import socket
import sys
import threading
import time
import traceback
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

DEFAULT_PORT = "8080"
DEFAULT_CONNECT_TIMEOUT = "10"        # opening an upstream connection, seconds
DEFAULT_TUNNEL_IDLE_TIMEOUT = "600"   # a CONNECT tunnel with no bytes, seconds
DEFAULT_FORWARD_TIMEOUT = "600"       # cleartext upstream sockets, seconds
DEFAULT_REFUSED_HOSTS = "192.168.122.1,10.0.2.2"  # the VM NAT gateways

CONNECT_PORT = 443   # the only port CONNECT may tunnel
CLEARTEXT_PORT = 80  # the only port proxy-form http:// requests may reach

MAX_BODY_BYTES = 64 * 1024 * 1024  # cleartext request bodies above this: 413
STREAM_CHUNK = 16 * 1024
SPLICE_CHUNK = 64 * 1024
RFILE_DRAIN_SECONDS = 0.05  # window for bytes pipelined past a CONNECT request

# Hop-by-hop headers are never forwarded; among them the ones the proxy must
# rewrite itself on the way out: proxy-authorization (checked locally), host
# (rebuilt for the origin), content-length (de-chunked bodies are re-sent with
# an exact one). Client "Authorization" is forwarded UNCHANGED: unlike the
# creds proxies this one injects no credentials, and some registries want the
# caller's own. date/server are dropped so the proxy's own are not doubled;
# expect is dropped so upstreams never gate a request the proxy accepted.
HOP_BY_HOP = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
    "host", "content-length", "date", "server", "expect",
})


class ConfigError(Exception):
    """The environment is missing or has a malformed setting; the proxy exits."""


class _RequestError(Exception):
    """A client request refused before the upstream is touched."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


_HOSTNAME_RE = re.compile(r"[a-z0-9._-]+")


def parse_host_list(raw: str, setting_name: str) -> frozenset[str]:
    """Comma-separated bare hostnames, lowercased; a leading dot includes
    subdomains. Anything else fails the load, in the ConfigError tone."""
    allowed = set()
    for entry in raw.split(","):
        entry = entry.strip().lower()
        if not entry:
            continue
        if not _HOSTNAME_RE.fullmatch(entry):
            raise ConfigError(
                f"{setting_name} entry {entry!r} is not a bare hostname"
                ' (no scheme, port, path or wildcards; write ".example.com"'
                " to match its subdomains too)"
            )
        allowed.add(entry)
    if not allowed:
        raise ConfigError(f"{setting_name} is empty: the proxy would forward nothing")
    return frozenset(allowed)


def host_matched(hosts: frozenset[str], host: str) -> bool:
    """Whether host is in hosts: case- and trailing-dot-insensitive; a
    ".domain" entry matches domain itself and any of its subdomains."""
    host = host.strip().lower()
    while host.endswith("."):
        host = host[:-1]
    if not host:
        return False
    if host in hosts:
        return True
    for entry in hosts:
        if entry.startswith(".") and (host.endswith(entry) or host == entry[1:]):
            return True
    return False


def parse_authority(authority: str) -> tuple[str, int] | None:
    """CONNECT's request-target is authority-form "host:port" (RFC 7231);
    returns (host, port), or None when the port is missing, not an integer in
    range, or the host is empty — CONNECT without a port is not tunnelled."""
    if authority.startswith("["):  # "[::1]:443": a bracketed IPv6 literal
        host, _, rest = authority.partition("]")
        host = host[1:]
        rest = rest[1:] if rest.startswith(":") else ""
    else:
        host, _, rest = authority.partition(":")
    host = host.strip()
    if not host or not rest.isdigit() or not 1 <= int(rest) <= 65535:
        return None
    return host, int(rest)


@dataclass
class Config:
    allowed_hosts: frozenset[str]
    refused_hosts: frozenset[str]  # refused with a no_proxy hint, ahead of the allowlist
    client_token: str | None  # None: open mode, any reachable caller may use the proxy
    listen_port: int
    connect_timeout: int       # opening one upstream connection, seconds
    tunnel_idle_timeout: int   # CONNECT tunnel with no bytes in either direction
    forward_timeout: int       # cleartext upstream sockets, seconds


def load_config(environ: dict | None = None) -> Config:
    """Read the environment into a Config; raise ConfigError with a plain note."""
    env = os.environ if environ is None else environ

    def setting(name: str, default: str | None) -> str | None:
        value = env.get(name)
        value = value.strip() if isinstance(value, str) else ""
        return value if value else default

    def seconds(name: str, default: str) -> int:
        raw = setting(name, default)
        try:
            value = int(raw)
        except ValueError:
            raise ConfigError(f"{name}={raw!r} is not an integer") from None
        if value < 1:
            raise ConfigError(f"{name}={value} must be at least 1 second")
        return value

    raw_hosts = setting("WEB_ALLOWED_HOSTS", None)
    if not raw_hosts:
        raise ConfigError("WEB_ALLOWED_HOSTS is not set: the proxy would forward nothing")
    allowed_hosts = parse_host_list(raw_hosts, "WEB_ALLOWED_HOSTS")
    refused_hosts = parse_host_list(
        setting("WEB_REFUSED_HOSTS", DEFAULT_REFUSED_HOSTS), "WEB_REFUSED_HOSTS"
    )

    return Config(
        allowed_hosts=allowed_hosts,
        refused_hosts=refused_hosts,
        client_token=setting("PROXY_CLIENT_TOKEN", None),
        listen_port=seconds("PROXY_PORT", DEFAULT_PORT),
        connect_timeout=seconds("PROXY_CONNECT_TIMEOUT", DEFAULT_CONNECT_TIMEOUT),
        tunnel_idle_timeout=seconds("PROXY_TUNNEL_IDLE_TIMEOUT", DEFAULT_TUNNEL_IDLE_TIMEOUT),
        forward_timeout=seconds("PROXY_FORWARD_TIMEOUT", DEFAULT_FORWARD_TIMEOUT),
    )


def make_handler(config: Config) -> type[BaseHTTPRequestHandler]:
    """Bind a Config to a fresh Handler class — one per server (tests make several)."""

    class Handler(PassthroughHandler):
        pass

    Handler.config = config
    return Handler


class PassthroughHandler(BaseHTTPRequestHandler):
    """Check each proxy request against the gateway refusal, the hostname
    allowlist and the optional client token, then either splice its CONNECT
    tunnel raw or forward its cleartext proxy-form request and stream the
    reply back."""

    config: Config | None = None
    protocol_version = "HTTP/1.1"
    server_version = "web-egressproxy/1.0"
    # A client socket idle longer than this is closed by the socket timeout
    # (which http.server's handle_one_request turns into a clean connection close).
    timeout = 900

    def do_CONNECT(self): self._tunnel()
    def do_GET(self): self._forward_cleartext()
    def do_POST(self): self._forward_cleartext()
    def do_HEAD(self): self._forward_cleartext()
    def do_PUT(self): self._forward_cleartext()
    def do_DELETE(self): self._forward_cleartext()
    def do_PATCH(self): self._forward_cleartext()
    def do_OPTIONS(self): self._forward_cleartext()

    def log_message(self, format, *args):
        sys.stderr.write(f"{self.log_date_time_string()} {format % args}\n")

    def _tunnel(self):
        """CONNECT host:443 — allowlist, resolve, connect, 200, then splice.

        Checks run before anything upstream is touched, in log-friendliness
        order: the authority form, the gateway-address refusal, the hostname
        allowlist, the port, the client token — then the connection.
        """
        started = time.monotonic()
        authority = self.path
        status = "-"
        sent = 0
        upstream_sock = None
        try:
            parsed = parse_authority(authority)
            if parsed is None:
                status = 400
                self._send_plain_error(400, 'egressproxy: CONNECT needs authority-form "host:443"')
                return
            host, port = parsed
            host = host.rstrip(".").lower()  # resolve exactly what was verified
            if host_matched(self.config.refused_hosts, host):
                status = 403
                self._send_plain_error(
                    403,
                    f"egressproxy: CONNECT {authority} is refused: {host} is the VM"
                    " network's gateway address and never goes through this proxy;"
                    " the creds proxies on its ports 8080 and 8081 are reached"
                    " directly. Put the address in the VM's no_proxy so proxy-aware"
                    " tools skip this proxy for it.",
                )
                return
            if not host_matched(self.config.allowed_hosts, host):
                status = 403
                self._send_plain_error(
                    403,
                    f"egressproxy: CONNECT {authority} is refused: {host} is not in"
                    " this proxy's WEB_ALLOWED_HOSTS.\nIf it should be allowed: add"
                    " it to WEB_ALLOWED_HOSTS in the proxy's .env and"
                    " `docker compose up -d` again.",
                )
                return
            if port != CONNECT_PORT:
                status = 403
                self._send_plain_error(
                    403,
                    f"egressproxy: CONNECT {authority} is refused: only port"
                    f" {CONNECT_PORT} is tunnelled (use an https:// URL; this proxy"
                    " carries TLS, it never terminates it)",
                )
                return
            if self.config.client_token and not self._token_ok():
                status = 407
                self._send_proxy_challenge()
                return

            # The proxy resolves and connects itself: the hostname in the
            # request is checked, but the address it stands for is whatever the
            # host's own resolver says — the VM cannot steer the connection.
            try:
                upstream_sock = socket.create_connection(
                    (host, port), timeout=self.config.connect_timeout
                )
            except (socket.timeout, TimeoutError):
                status = 504
                self._send_plain_error(504, f"egressproxy: connecting to {host}:{port} timed out")
                return
            except OSError as e:
                status = 502
                self._send_plain_error(502, f"egressproxy: could not reach {host}:{port}: {_brief(e)}")
                return

            status = 200
            self.send_response(200, "Connection established")
            self.end_headers()
            self._headers_sent = True
            self.close_connection = True  # the tunnel replaces the HTTP conversation
            sent = self._splice(upstream_sock, self._drain_rfile())
        finally:
            if upstream_sock is not None:
                try:
                    upstream_sock.close()
                except OSError:
                    pass
            elapsed = time.monotonic() - started
            sys.stderr.write(
                f"{self.log_date_time_string()} {self.client_address[0]} CONNECT"
                f" {authority} -> {status} ({sent} bytes out, {elapsed:.1f}s)\n"
            )

    def _splice(self, upstream: socket.socket, leftover: bytes) -> int:
        """Shuttle raw bytes between the client and the upstream until either
        side closes or the tunnel goes idle past its timeout.

        The tunnel's bytes are end-to-end TLS ciphertext: the proxy never sees
        the requests inside — hence a hostname-scoped rather than URL-scoped
        allowlist. Returns the count of bytes relayed to the client.
        """
        client = self.connection
        # The idle timeout bounds both directions: reads are select-gated (so
        # the timeout also ages out a tunnel where neither side speaks), and
        # the same bound keeps a stalled peer from wedging a blocking write.
        client.settimeout(self.config.tunnel_idle_timeout)
        upstream.settimeout(self.config.tunnel_idle_timeout)
        sockets = (client, upstream)
        relayed = 0
        try:
            if leftover:
                upstream.sendall(leftover)
            while True:
                readable, _, _ = select.select(sockets, [], [], self.config.tunnel_idle_timeout)
                if not readable:
                    break  # neither side sent a byte within the idle timeout
                for source in readable:
                    sink = upstream if source is client else client
                    data = source.recv(SPLICE_CHUNK)
                    if not data:
                        return relayed  # that side closed; the tunnel is over
                    sink.sendall(data)
                    if sink is client:
                        relayed += len(data)
        except (BrokenPipeError, ConnectionResetError, socket.timeout, OSError):
            pass  # either side went away mid-relay; the finally's cleanup finishes it
        finally:
            self.close_connection = True
        return relayed

    def _drain_rfile(self) -> bytes:
        """Hand over bytes a client pipelined past the CONNECT request's blank line.

        BaseHTTPRequestHandler parses the request through a buffered reader, so
        a client that wrote its first tunnel bytes without waiting for the 200
        would leave them in self.rfile's buffer, invisible to select() on the
        socket. Peek into that buffer within a short window: a conforming
        client waits for the 200 and has nothing buffered, and the peek's raw
        read then times out quietly instead of hanging on a quiet tunnel.
        """
        sock = self.connection
        previous = sock.gettimeout()
        try:
            sock.settimeout(RFILE_DRAIN_SECONDS)
            try:
                return self.rfile.peek(0) or b""
            except (socket.timeout, TimeoutError, OSError, ValueError):
                return b""
        finally:
            sock.settimeout(previous)

    def _token_ok(self) -> bool:
        """The client token on Proxy-Authorization: Bearer, or Basic — the way
        tooling configured with user:token@proxy URLs sends it."""
        header = self.headers.get("Proxy-Authorization") or ""
        scheme, _, value = header.partition(" ")
        scheme = scheme.lower()
        value = value.strip()
        if scheme == "bearer":
            candidate = value
        elif scheme == "basic":
            try:
                decoded = base64.b64decode(value, validate=True).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                return False
            candidate = decoded.partition(":")[2] if ":" in decoded else decoded
        else:
            return False
        return hmac.compare_digest(candidate, self.config.client_token)

    def _send_plain_error(self, status: int, message: str) -> None:
        """A plain-text refusal — the shape a refused CONNECT leaves curl or
        pip reading on the console."""
        if getattr(self, "_headers_sent", False):
            self.close_connection = True  # the reply already started; close instead
            return
        body = message.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self._headers_sent = True
        try:
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_proxy_challenge(self) -> None:
        """407 with a Proxy-Authenticate challenge, per proxy authentication."""
        body = b"web-egressproxy: missing or wrong proxy client token\n"
        self.send_response(407, "Proxy Authentication Required")
        self.send_header("Proxy-Authenticate", 'Basic realm="web-egressproxy"')
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self._headers_sent = True
        try:
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _forward_cleartext(self):
        """Forward one proxy-form request (method http://host:80/...), letting
        the upstream's reply stream back as it arrives.

        /health is answered locally (the container healthcheck, no token).
        Origin-form requests mean the caller is not using this proxy as a
        proxy at all: refused with a pointer to http_proxy instead.
        """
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

            parts = urlsplit(path)
            if not parts.scheme and not parts.netloc:
                status = 403
                self._send_json_error(
                    403,
                    f"egressproxy: {path_only} is an origin-form request; this proxy"
                    " only forwards proxy-form requests — point the caller's"
                    " http_proxy (and https_proxy) at this proxy's address",
                )
                return
            if parts.scheme != "http":
                status = 403
                self._send_json_error(
                    403,
                    f"egressproxy: {parts.scheme}:// travels as CONNECT host:{CONNECT_PORT},"
                    " not as a proxy-form request (only http:// is forwarded in the clear)",
                )
                return
            host = (parts.hostname or "").strip().rstrip(".").lower()
            port = parts.port or CLEARTEXT_PORT
            if host_matched(self.config.refused_hosts, host):
                status = 403
                self._send_json_error(
                    403,
                    f"egressproxy: {host} is the VM network's gateway address and never"
                    " goes through this proxy; put it in the VM's no_proxy so traffic"
                    " to the creds proxies (ports 8080 and 8081) bypasses this proxy",
                )
                return
            if not host_matched(self.config.allowed_hosts, host):
                status = 403
                self._send_json_error(
                    403,
                    f"egressproxy: host {host} is not in this proxy's WEB_ALLOWED_HOSTS."
                    " If it should be allowed: add it to WEB_ALLOWED_HOSTS in the"
                    " proxy's .env and `docker compose up -d` again.",
                )
                return
            if port != CLEARTEXT_PORT:
                status = 403
                self._send_json_error(
                    403,
                    f"egressproxy: only port {CLEARTEXT_PORT} is forwarded for http://"
                    " proxy-form requests; use https:// (tunnelled as CONNECT) instead",
                )
                return
            if self.config.client_token and not self._token_ok():
                status = 407
                self._send_proxy_challenge()
                return

            body = self._read_body()
            origin_path = parts.path or "/"
            if parts.query:
                origin_path += "?" + parts.query
            conn = http.client.HTTPConnection(host, port, timeout=self.config.forward_timeout)
            try:
                conn.request(self.command, origin_path, body=body, headers=self._upstream_headers(host, port))
                response = conn.getresponse()
            except (socket.timeout, TimeoutError):
                status = 504
                self._send_json_error(504, "egressproxy: the upstream timed out")
                return
            except (OSError, http.client.HTTPException) as e:
                status = 502
                self._send_json_error(502, f"egressproxy: could not reach the upstream: {_brief(e)}")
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
                self._send_json_error(500, "egressproxy: internal proxy error (see the container log)")
        finally:
            if conn is not None:
                conn.close()
            elapsed = time.monotonic() - started
            sys.stderr.write(
                f"{self.log_date_time_string()} {self.client_address[0]} {self.command} {path}"
                f" -> {status} ({sent} bytes out, {elapsed:.1f}s)\n"
            )

    def _read_body(self) -> bytes:
        """Consume the request body fully before the upstream is touched.

        Chunked bodies are de-chunked and re-sent with an exact Content-Length;
        everything is read into memory only up to the 64 MB cap (dependency
        tools upload next to nothing; fetches stream back, not up).
        """
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            return self._read_chunked_body()
        raw = self.headers.get("Content-Length")
        if raw is None:
            return b""
        try:
            length = int(raw)
        except ValueError:
            raise _RequestError(400, "egressproxy: Content-Length is not an integer") from None
        if length < 0:
            raise _RequestError(400, "egressproxy: Content-Length is negative")
        if length > MAX_BODY_BYTES:
            raise _RequestError(413, f"egressproxy: request body is above the {MAX_BODY_BYTES} byte cap")
        return self._read_exact(length)

    def _read_exact(self, length: int) -> bytes:
        chunks, remaining = [], length
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise _RequestError(400, "egressproxy: the request body ended early")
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
                raise _RequestError(400, "egressproxy: malformed chunked request body") from None
            if size > MAX_BODY_BYTES - total:
                raise _RequestError(413, f"egressproxy: request body is above the {MAX_BODY_BYTES} byte cap")
            if size == 0:
                while self.rfile.readline(1024) not in (b"\r\n", b"\n", b""):
                    pass  # consume and discard trailers until the blank line
                return b"".join(chunks)
            chunks.append(self._read_exact(size))
            total += size
            self.rfile.readline(1024)  # the CRLF that follows each chunk

    def _upstream_headers(self, host: str, port: int) -> dict:
        headers = {
            name: value
            for name, value in self.headers.items()
            if name.lower() not in HOP_BY_HOP
        }
        headers["Host"] = host if port == 80 else f"{host}:{port}"
        return headers

    def _relay(self, response: http.client.HTTPResponse) -> int:
        """Send the upstream reply's status and headers, then stream its body back.

        Bodies with a declared length are copied length-delimited; bodies
        without one (registries streaming large tarballs) are forwarded block
        by block the moment they arrive and delimited to the caller by closing
        the socket. Redirects pass through untouched: the caller follows them,
        and each hop comes back through this proxy to be allowlisted again.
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
    hosts = ", ".join(sorted(config.allowed_hosts))
    refused = ", ".join(sorted(config.refused_hosts)) or "(none)"
    sys.stderr.write(
        f"web-egressproxy listening on 0.0.0.0:{config.listen_port} (mode {mode}),"
        f" allowlist: {hosts}, refused hosts: {refused}\n"
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
