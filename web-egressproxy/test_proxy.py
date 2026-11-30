"""Tests for the web egress proxy. Run with `python -m unittest discover -v`
from this directory.

Each test starts fake origins plus a proxy instance pointed at them, then
drives the proxy with http.client and hand-built raw requests.

The proxy resolves allowlisted hostnames itself and connects on the real
ports (443 for CONNECT, 80 for cleartext), so getaddrinfo is patched to
answer with the fake origins' bound ephemeral addresses: no privileged ports,
no network — and the proxy's own resolution path (the client never supplies
an address) is exercised for real. Inside a CONNECT tunnel the bytes are
plain HTTP, since TLS in production only ever runs between the two end
points the proxy splices.
"""

import base64
import http.client
import json
import re
import socket
import threading
import time
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import proxy

# A small, well-formed 200 the fake origins hand back through tunnels.
RESPONSE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Type: text/html\r\n"
    b"Content-Length: 5\r\n"
    b"Connection: close\r\n"
    b"\r\n"
    b"hello"
)

# The request a tunnel test sends once its CONNECT is established.
TUNNEL_REQUEST = (
    b"GET /simple/babel/ HTTP/1.1\r\n"
    b"Host: fake-pypi.test\r\n"
    b"Connection: close\r\n"
    b"\r\n"
)


class FakeOrigin:
    """A raw TCP origin behind a CONNECT tunnel: records the exact bytes of
    each request and answers either with one blob, with a paced list of
    (bytes, settle_seconds) steps, or — reply None, steps None — with nothing
    at all. Plain HTTP on the wire, as described in the module docstring."""

    def __init__(self, reply: bytes | None = RESPONSE, steps: list | None = None, hold: float = 0):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.hits = 0  # connections that reached a request (contact checks)
        self.requests = []  # exact raw bytes received, one entry per connection
        self.wrote_at = []  # when each reply step was written (streaming checks)
        self._reply = reply
        self._steps = steps
        self._hold = hold  # after a request: keep the connection silent this long
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        with conn:
            try:
                conn.settimeout(15)
                head = b""
                while b"\r\n\r\n" not in head:
                    part = conn.recv(65536)
                    if not part:
                        return  # the tunnel closed before a full request head
                    head += part
                header_blob, _, rest = head.partition(b"\r\n\r\n")
                match = re.search(rb"(?i)^content-length: (\d+)", header_blob, re.MULTILINE)
                expected = int(match.group(1)) if match else 0
                while len(rest) < expected:
                    part = conn.recv(65536)
                    if not part:
                        break
                    rest += part
                self.requests.append(head + rest)
                self.hits += 1
                if self._reply is not None:
                    self.wrote_at.append(time.monotonic())
                    conn.sendall(self._reply)
                elif self._steps is not None:
                    for payload, settle in self._steps:
                        self.wrote_at.append(time.monotonic())
                        conn.sendall(payload)
                        if settle:
                            time.sleep(settle)
                if self._hold:
                    time.sleep(self._hold)  # the caller wants a connection that never answers
            except OSError:
                return  # the proxy (or its idle timeout) closed mid-conversation
        # this connection is done; _serve keeps accepting new ones

    def close(self):
        self.sock.close()


def resolve_mapper(mapping: dict, refuse: set | None = None):
    """Patch socket.getaddrinfo so the proxy's own resolution answers with the
    fake origins' (ip, ephemeral port) whatever port was asked for; names in
    `refuse` raise gaierror, and every other non-numeric name raises gaierror
    too (this fake has no DNS — so allowed-but-unresolvable is deterministic),
    while numeric addresses still reach the real resolver. Every lookup is
    recorded in the returned list for no-contact assertions."""
    real = socket.getaddrinfo
    seen = []

    def resolve(host, port, *args, **kwargs):
        seen.append(host)
        if host in mapping:
            ip, mapped_port = mapping[host]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, mapped_port))]
        if refuse and host in refuse:
            raise socket.gaierror(-2, f"fake test resolver: {host!r} refused")
        try:
            socket.inet_aton(host)  # a numeric address: keep the real resolver
        except OSError:
            raise socket.gaierror(-2, f"fake test resolver: {host!r} is not mapped") from None
        return real(host, port, *args, **kwargs)

    return mock.patch("socket.getaddrinfo", side_effect=resolve), seen


class FakeUpstreamHandler(BaseHTTPRequestHandler):
    """A plain HTTP origin for cleartext proxy-form tests: records each
    request and answers from self.server.routes.

    A route is (status, headers, chunks); each chunk is (bytes, settle_seconds):
    it is written and flushed immediately after the previous chunk's settle
    delay, so tests can observe streaming. A route without a Content-Length
    header is delimited by closing the connection.
    """

    protocol_version = "HTTP/1.1"

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        self.server.requests.append(
            {
                "method": self.command,
                "path": self.path,
                "headers": dict(self.headers.items()),
                "body": body,
            }
        )
        route = self.server.routes.get((self.command, self.path.split("?", 1)[0]))
        if route is None:
            payload = b'{"error": "no route in the fake upstream"}'
            self.send_response(404)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        status, headers, chunks = route
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        declared = any(name.lower() == "content-length" for name, _ in headers)
        if not declared and self.command != "HEAD" and status not in (204, 304):
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command == "HEAD":
            return
        for payload, settle in chunks:
            self.wfile.write(payload)
            self.wfile.flush()
            if settle:
                time.sleep(settle)

    def do_GET(self): self._handle()
    def do_POST(self): self._handle()
    def do_HEAD(self): self._handle()

    def log_message(self, format, *args):
        pass


def start_fake_upstream(routes: dict):
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeUpstreamHandler)
    server.routes = routes
    server.requests = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def start_proxy(env: dict):
    server = proxy.make_server(proxy.load_config(env), host="127.0.0.1", port=0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def connect_request(proxy_port: int, authority: str, headers: dict | None = None,
                    timeout: float = 10) -> tuple[int, bytes, socket.socket]:
    """One hand-built CONNECT; returns (status, reply_head, socket). The
    socket is left as-is: right after the reply head (a 200 leaves it exactly
    at the tunnel start; a refusal still has its body to read)."""
    payload = f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
    for name, value in (headers or {}).items():
        payload += f"{name}: {value}\r\n"
    payload += "\r\n"
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    sock.sendall(payload.encode("ascii"))
    head = b""
    while b"\r\n\r\n" not in head:
        part = sock.recv(65536)
        if not part:
            sock.close()
            raise AssertionError("proxy closed before a full reply head")
        head += part
    status = int(head.split(b"\r\n", 1)[0].split()[1])
    return status, head, sock


def read_response(sock: socket.socket, head: bytes, timeout: float = 10) -> tuple[int, bytes]:
    """Finish reading the response whose head is already in `head`: to
    Content-Length when declared, otherwise to EOF. Returns (status, body)."""
    sock.settimeout(timeout)
    header_blob, _, body = head.partition(b"\r\n\r\n")
    status = int(header_blob.split(b"\r\n", 1)[0].split()[1])
    match = re.search(rb"(?i)^content-length: (\d+)", header_blob, re.MULTILINE)
    if match is None:
        while True:
            part = sock.recv(65536)
            if not part:
                break
            body += part
    else:
        target = int(match.group(1))
        while len(body) < target:
            part = sock.recv(65536)
            if not part:
                break
            body += part
        body = body[:target]
    sock.close()
    return status, body


def read_to_eof(sock: socket.socket, timeout: float = 10) -> bytes:
    """Read a tunnel'd response to EOF (the fake origins close after replying)."""
    sock.settimeout(timeout)
    data = b""
    while True:
        part = sock.recv(65536)
        if not part:
            break
        data += part
    sock.close()
    return data


def refuse_body(head: bytes, body: bytes) -> str:
    """The plain-text refusal body as a str, for asserting on the hints."""
    return body.decode("utf-8")


def chunked_payload(path: str, chunks: list[bytes], headers: dict | None = None, method="POST") -> bytes:
    """A hand-built request with a chunked body, the way tooling that streams
    an upload it cannot size in advance would send it."""
    head = f"{method} {path} HTTP/1.1\r\nHost: tests\r\nTransfer-Encoding: chunked\r\n"
    for name, value in (headers or {}).items():
        head += f"{name}: {value}\r\n"
    head += "\r\n"
    body = b"".join(f"{len(b):x}\r\n".encode("ascii") + b + b"\r\n" for b in chunks) + b"0\r\n\r\n"
    return head.encode("ascii") + body


def basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


class TunnelMixin:
    """Shared helpers for tests that establish CONNECT tunnels through
    self.proxy_port with a fake origin at self.origin."""

    def established(self, authority: str = "fake-pypi.test:443", headers: dict | None = None) -> socket.socket:
        status, head, sock = connect_request(self.proxy_port, authority, headers=headers)
        self.assertEqual(status, 200, f"CONNECT {authority} did not establish: {head!r}")
        return sock

    def wait_for_origin(self, count: int = 1, timeout: float = 5) -> list:
        deadline = time.monotonic() + timeout
        while len(self.origin.requests) < count and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertGreaterEqual(len(self.origin.requests), count)
        return self.origin.requests


class TunnelTests(unittest.TestCase, TunnelMixin):
    """CONNECT against an open-mode proxy whose resolver and origin are fakes."""

    ENV = {"WEB_ALLOWED_HOSTS": "fake-pypi.test,.pythonhosted.test,closed.test"}

    def setUp(self):
        self.origin = FakeOrigin()
        mapping = {
            "fake-pypi.test": ("127.0.0.1", self.origin.port),
            "files.pythonhosted.test": ("127.0.0.1", self.origin.port),
            "closed.test": ("127.0.0.1", dead_port()),
        }
        self.resolver, self.resolved = resolve_mapper(mapping)
        self.resolver.start()
        self.addCleanup(self.resolver.stop)
        self.proxy, self.proxy_port = start_proxy(self.ENV)
        self.addCleanup(self.proxy.shutdown)
        self.addCleanup(self.proxy.server_close)
        self.addCleanup(self.origin.close)

    def test_standard_library_client_tunnels(self):
        """http.client with set_tunnel — the exact shape every proxy-aware
        tool speaks — gets the origin's reply through the tunnel."""
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy_port, timeout=30)
        conn.set_tunnel("fake-pypi.test", 443)
        conn.request("GET", "/simple/babel/")
        response = conn.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(response.read(), b"hello")
        conn.close()
        self.assertEqual(len(self.wait_for_origin()), 1)
        self.assertIn(b"GET /simple/babel/ HTTP/1.1", self.origin.requests[0])

    def test_splice_is_byte_exact_in_both_directions(self):
        sock = self.established()
        sock.sendall(TUNNEL_REQUEST)
        self.assertEqual(self.wait_for_origin()[0], TUNNEL_REQUEST)
        self.assertEqual(read_to_eof(sock), RESPONSE)

    def test_bytes_pipelined_past_the_connect_are_not_lost(self):
        """A client that writes its first tunnel bytes without waiting for the
        200 has them buffered in the request parser; the drain must hand them
        to the upstream before splicing."""
        sock = socket.create_connection(("127.0.0.1", self.proxy_port), timeout=10)
        sock.sendall(
            b"CONNECT fake-pypi.test:443 HTTP/1.1\r\nHost: fake-pypi.test\r\n\r\n"
            + TUNNEL_REQUEST
        )
        head = b""
        while b"\r\n\r\n" not in head:
            part = sock.recv(65536)
            if not part:
                break
            head += part
        head_blob, _, tail = head.partition(b"\r\n\r\n")
        self.assertTrue(head_blob.startswith(b"HTTP/1.1 200"))
        self.assertEqual(self.wait_for_origin()[0], TUNNEL_REQUEST)
        tail += read_to_eof(sock)
        self.assertTrue(tail.endswith(RESPONSE[-20:]))
        self.assertIn(b"HTTP/1.1 200 OK", tail)  # the origin's own reply

    def test_refused_host_gets_403_with_allowlist_hint_and_no_contact(self):
        status, head, sock = connect_request(self.proxy_port, "forbidden.test:443")
        status, body = read_response(sock, head)
        self.assertEqual(status, 403)
        self.assertIn("WEB_ALLOWED_HOSTS", refuse_body(head, body))
        self.assertEqual(self.origin.hits, 0)
        self.assertNotIn("forbidden.test", self.resolved)

    def test_non_443_port_is_refused(self):
        status, head, sock = connect_request(self.proxy_port, "fake-pypi.test:8443")
        status, body = read_response(sock, head)
        self.assertEqual(status, 403)
        self.assertIn("443", refuse_body(head, body))
        self.assertEqual(self.origin.hits, 0)

    def test_authority_form_is_required(self):
        """CONNECT without a port is not tunnelled and not guessed at."""
        status, head, sock = connect_request(self.proxy_port, "fake-pypi.test")
        status, _ = read_response(sock, head)
        self.assertEqual(status, 400)

    def test_hostname_match_ignores_case_and_trailing_dot(self):
        sock = self.established("FAKE-PyPI.TEST.:443")
        sock.sendall(TUNNEL_REQUEST)
        self.assertEqual(len(self.wait_for_origin()), 1)
        self.assertEqual(self.origin.requests[0], TUNNEL_REQUEST)

    def test_leading_dot_entry_matches_subdomains(self):
        sock = self.established("files.pythonhosted.test:443")
        sock.sendall(TUNNEL_REQUEST)
        self.assertEqual(len(self.wait_for_origin()), 1)

    def test_allowed_but_unresolvable_gets_502(self):
        """A subdomain the resolver cannot answer for is a 502 — an allowlist
        problem would be a 403, so the two failures stay distinguishable."""
        status, head, sock = connect_request(self.proxy_port, "a.files.pythonhosted.test:443")
        status, body = read_response(sock, head)
        self.assertEqual(status, 502)
        self.assertIn("could not reach", refuse_body(head, body))

    def test_unconnectable_upstream_gets_502(self):
        status, head, sock = connect_request(self.proxy_port, "closed.test:443")
        status, body = read_response(sock, head)
        self.assertEqual(status, 502)
        self.assertIn("could not reach", refuse_body(head, body))

    def test_gateway_address_is_refused_with_no_proxy_hint(self):
        status, head, sock = connect_request(self.proxy_port, "192.168.122.1:443")
        status, body = read_response(sock, head)
        self.assertEqual(status, 403)
        self.assertIn("no_proxy", refuse_body(head, body))
        self.assertEqual(self.origin.hits, 0)


class StreamingTunnelTest(unittest.TestCase, TunnelMixin):
    """A paced origin behind the tunnel: relay must stream, not buffer."""

    def setUp(self):
        self.origin = FakeOrigin(None, steps=[(b"A" * 100, 0), (b"B" * 100, 1.0), (b"C" * 100, 0)])
        self.resolver, self.resolved = resolve_mapper({"fake-pypi.test": ("127.0.0.1", self.origin.port)})
        self.resolver.start()
        self.addCleanup(self.resolver.stop)
        self.proxy, self.proxy_port = start_proxy({"WEB_ALLOWED_HOSTS": "fake-pypi.test"})
        self.addCleanup(self.proxy.shutdown)
        self.addCleanup(self.proxy.server_close)
        self.addCleanup(self.origin.close)

    def test_first_chunk_arrives_well_before_the_origin_finishes(self):
        sock = self.established()
        started = time.monotonic()
        sock.sendall(TUNNEL_REQUEST)
        sock.settimeout(10)
        first = sock.recv(65536)
        elapsed = time.monotonic() - started
        self.assertEqual(first, b"A" * 100)  # relayed the moment it was written
        self.assertLess(elapsed, 0.5)        # the origin's next step is a 1.0s settle
        self.assertEqual(first + read_to_eof(sock), b"A" * 100 + b"B" * 100 + b"C" * 100)


class TunnelIdleTimeoutTest(unittest.TestCase, TunnelMixin):
    """A tunnel neither side speaks in dies on the idle timeout alone."""

    def setUp(self):
        self.origin = FakeOrigin(reply=None)  # accepts, never replies
        self.resolver, self.resolved = resolve_mapper({"fake-pypi.test": ("127.0.0.1", self.origin.port)})
        self.resolver.start()
        self.addCleanup(self.resolver.stop)
        self.proxy, self.proxy_port = start_proxy(
            {"WEB_ALLOWED_HOSTS": "fake-pypi.test", "PROXY_TUNNEL_IDLE_TIMEOUT": "1"}
        )
        self.addCleanup(self.proxy.shutdown)
        self.addCleanup(self.proxy.server_close)
        self.addCleanup(self.origin.close)

    def test_silent_tunnel_is_closed_by_the_proxy(self):
        sock = self.established()
        started = time.monotonic()
        self.assertEqual(read_to_eof(sock, timeout=15), b"")
        self.assertLess(time.monotonic() - started, 8)  # 1s idle + slack, not the 15s read cap
        self.assertEqual(self.origin.hits, 0)  # the tunnel carried no request at all


def dead_port() -> int:
    """A bound-then-closed port: connecting to it is refused immediately."""
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def proxy_request(port: int, target: str, method: str = "GET", body=None, headers=None,
                  timeout: float = 30) -> tuple[int, dict, bytes]:
    """One http.client request against the proxy; response fully read.
    Absolute-form targets make http.client send standard proxy-form requests."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(method, target, body=body, headers=headers or {})
        response = conn.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        conn.close()


class CleartextTests(unittest.TestCase):
    """Proxy-form http:// requests against an open-mode proxy and a fake
    HTTP-shaped upstream (like the houses' other fake upstreams)."""

    ENV = {"WEB_ALLOWED_HOSTS": "fake-pypi.test,closed.test"}

    def setUp(self):
        self.upstream, self.upstream_port = start_fake_upstream(self.routes())
        self.resolver, self.resolved = resolve_mapper({
            "fake-pypi.test": ("127.0.0.1", self.upstream_port),
            "closed.test": ("127.0.0.1", dead_port()),
        })
        self.resolver.start()
        self.addCleanup(self.resolver.stop)
        self.proxy, self.proxy_port = start_proxy(self.ENV)
        self.addCleanup(self.proxy.shutdown)
        self.addCleanup(self.proxy.server_close)
        self.addCleanup(self.upstream.shutdown)
        self.addCleanup(self.upstream.server_close)

    def routes(self):
        return {
            ("GET", "/simple/babel/"): (
                200,
                [("Content-Type", "text/html"), ("Content-Length", "5")],
                [(b"hello", 0)],
            ),
            ("POST", "/upload"): (
                201,
                [("Content-Type", "application/json"), ("Content-Length", "16")],
                [(b'{"status": "ok"}', 0)],
            ),
            ("GET", "/streamed"): (
                200,
                [("Content-Type", "application/octet-stream")],
                [(b"A" * 50, 0), (b"B" * 50, 0.6), (b"C" * 50, 0)],
            ),
        }

    def raw(self, payload: bytes, timeout: float = 10) -> tuple[int, bytes]:
        sock = socket.create_connection(("127.0.0.1", self.proxy_port), timeout=timeout)
        sock.sendall(payload)
        head = b""
        while b"\r\n\r\n" not in head:
            part = sock.recv(65536)
            if not part:
                break
            head += part
        return read_response(sock, head)

    def test_proxy_form_get_arrives_as_origin_form(self):
        status, _, payload = proxy_request(self.proxy_port, "http://fake-pypi.test/simple/babel/")
        self.assertEqual(status, 200)
        self.assertEqual(payload, b"hello")
        recorded = self.upstream.requests[0]
        self.assertEqual(recorded["method"], "GET")
        self.assertEqual(recorded["path"], "/simple/babel/")  # origin-form on that wire
        self.assertEqual(recorded["headers"].get("Host"), "fake-pypi.test")  # rewritten

    def test_denied_host_gets_403_without_contact(self):
        status, _, payload = proxy_request(self.proxy_port, "http://forbidden.test/thing")
        self.assertEqual(status, 403)
        self.assertIn("WEB_ALLOWED_HOSTS", json.loads(payload)["error"])
        self.assertNotIn("forbidden.test", self.resolved)
        self.assertEqual(self.upstream.requests, [])

    def test_cleartext_non_80_port_is_refused(self):
        status, _, payload = proxy_request(self.proxy_port, "http://fake-pypi.test:8443/thing")
        self.assertEqual(status, 403)
        self.assertIn("80", json.loads(payload)["error"])
        self.assertEqual(self.upstream.requests, [])

    def test_https_scheme_refused_with_connect_hint(self):
        status, _, payload = proxy_request(self.proxy_port, "https://fake-pypi.test/simple/babel/")
        self.assertEqual(status, 403)
        self.assertIn("CONNECT", json.loads(payload)["error"])

    def test_origin_form_gets_a_proxy_hint(self):
        """A request aimed at the proxy as if it were an origin means the
        caller has no proxy environment set at all."""
        status, body = self.raw(b"GET /simple/babel/ HTTP/1.1\r\nHost: fake-pypi.test\r\n\r\n")
        self.assertEqual(status, 403)
        self.assertIn("http_proxy", body.decode("utf-8"))
        self.assertEqual(self.upstream.requests, [])

    def test_gateway_address_gets_a_no_proxy_hint(self):
        status, _, payload = proxy_request(self.proxy_port, "http://192.168.122.1:8081/health")
        self.assertEqual(status, 403)
        self.assertIn("no_proxy", json.loads(payload)["error"])
        self.assertEqual(self.upstream.requests, [])

    def test_post_body_relayed_with_exact_content_length(self):
        status, _, payload = proxy_request(
            self.proxy_port, "http://fake-pypi.test/upload", method="POST",
            body=b"upload-body-bytes", headers={"X-Trace": "t1", "Authorization": "Bearer user-token"},
        )
        self.assertEqual(status, 201)
        self.assertEqual(payload, b'{"status": "ok"}')
        recorded = self.upstream.requests[0]
        self.assertEqual(recorded["body"], b"upload-body-bytes")
        self.assertEqual(recorded["headers"].get("Content-Length"), "17")
        self.assertEqual(recorded["headers"].get("X-Trace"), "t1")
        self.assertEqual(recorded["headers"].get("Authorization"), "Bearer user-token")
        self.assertIsNone(recorded["headers"].get("Transfer-Encoding"))

    def test_chunked_body_is_dechunked_and_redeclared(self):
        status, body = self.raw(chunked_payload("http://fake-pypi.test/upload", [b"AAA", b"BB"]))
        self.assertEqual(status, 201)
        recorded = self.upstream.requests[0]
        self.assertEqual(recorded["body"], b"AAABB")
        self.assertEqual(recorded["headers"].get("Content-Length"), "5")
        self.assertIsNone(recorded["headers"].get("Transfer-Encoding"))

    def test_proxy_authorization_is_dropped_but_caller_authorization_is_kept(self):
        status, _, payload = proxy_request(
            self.proxy_port, "http://fake-pypi.test/simple/babel/",
            headers={"Proxy-Authorization": "Bearer proxy-token"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload, b"hello")
        self.assertIsNone(self.upstream.requests[0]["headers"].get("Proxy-Authorization"))

    def test_body_cap_is_enforced_before_any_contact(self):
        with mock.patch.object(proxy, "MAX_BODY_BYTES", 8):
            status, _, _ = proxy_request(
                self.proxy_port, "http://fake-pypi.test/upload", method="POST", body=b"123456789"
            )
        self.assertEqual(status, 413)
        self.assertEqual(self.upstream.requests, [])

    def test_upstream_unreachable_gets_502(self):
        status, _, payload = proxy_request(self.proxy_port, "http://closed.test/thing")
        self.assertEqual(status, 502)
        self.assertIn("could not reach", json.loads(payload)["error"])

    def test_health_is_answered_locally(self):
        status, headers, payload = proxy_request(self.proxy_port, "/health")
        self.assertEqual(status, 200)
        self.assertEqual(payload, b"ok\n")
        self.assertEqual(self.upstream.requests, [])
        status, _, payload = proxy_request(self.proxy_port, "/health", method="HEAD")
        self.assertEqual(status, 200)
        self.assertEqual(payload, b"")

    def test_relay_streams_chunk_by_chunk(self):
        started = time.monotonic()
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy_port, timeout=30)
        conn.request("GET", "http://fake-pypi.test/streamed")
        response = conn.getresponse()
        first = response.read(50)
        elapsed = time.monotonic() - started
        self.assertEqual(first, b"A" * 50)
        self.assertLess(elapsed, 0.35)  # the fake writes the next chunk 0.6s later
        self.assertEqual(first + response.read(), b"A" * 50 + b"B" * 50 + b"C" * 50)
        conn.close()


class CleartextTimeoutTest(unittest.TestCase):
    """An upstream that accepts and then says nothing: the forward timeout."""

    def setUp(self):
        self.origin = FakeOrigin(reply=None, hold=30)  # accepts, records, never replies
        self.resolver, self.resolved = resolve_mapper({"slow.test": ("127.0.0.1", self.origin.port)})
        self.resolver.start()
        self.addCleanup(self.resolver.stop)
        self.proxy, self.proxy_port = start_proxy(
            {"WEB_ALLOWED_HOSTS": "slow.test", "PROXY_FORWARD_TIMEOUT": "1"}
        )
        self.addCleanup(self.proxy.shutdown)
        self.addCleanup(self.proxy.server_close)
        self.addCleanup(self.origin.close)

    def test_unresponsive_upstream_gets_504(self):
        started = time.monotonic()
        status, _, payload = proxy_request(self.proxy_port, "http://slow.test/slow")
        self.assertEqual(status, 504)
        self.assertIn("timed out", json.loads(payload)["error"])
        self.assertLess(time.monotonic() - started, 10)


class TokenTests(unittest.TestCase, TunnelMixin):
    """PROXY_CLIENT_TOKEN gates both paths on Proxy-Authorization."""

    ENV = {"WEB_ALLOWED_HOSTS": "fake-pypi.test", "PROXY_CLIENT_TOKEN": "client-secret"}

    def setUp(self):
        self.origin = FakeOrigin()
        self.resolver, self.resolved = resolve_mapper({"fake-pypi.test": ("127.0.0.1", self.origin.port)})
        self.resolver.start()
        self.addCleanup(self.resolver.stop)
        self.proxy, self.proxy_port = start_proxy(self.ENV)
        self.addCleanup(self.proxy.shutdown)
        self.addCleanup(self.proxy.server_close)
        self.addCleanup(self.origin.close)

    def test_connect_without_token_gets_a_407_challenge(self):
        status, head, sock = connect_request(self.proxy_port, "fake-pypi.test:443")
        self.assertEqual(status, 407)
        self.assertIn(b"proxy-authenticate", head.lower())
        sock.close()
        self.assertEqual(self.origin.hits, 0)

    def test_connect_with_wrong_token_gets_407(self):
        status, head, sock = connect_request(
            self.proxy_port, "fake-pypi.test:443", headers={"Proxy-Authorization": "Bearer nope"}
        )
        self.assertEqual(status, 407)
        sock.close()

    def test_connect_with_bearer_token_is_tunnelled(self):
        sock = self.established(
            "fake-pypi.test:443", headers={"Proxy-Authorization": "Bearer client-secret"}
        )
        sock.sendall(TUNNEL_REQUEST)
        self.assertEqual(self.wait_for_origin()[0], TUNNEL_REQUEST)
        self.assertEqual(read_to_eof(sock), RESPONSE)

    def test_cleartext_without_token_gets_407(self):
        status, _, payload = proxy_request(self.proxy_port, "http://fake-pypi.test/simple/babel/")
        self.assertEqual(status, 407)
        self.assertIn("token", json.loads(payload)["error"])
        self.assertEqual(self.origin.hits, 0)

    def test_cleartext_with_basic_token_is_forwarded(self):
        status, _, payload = proxy_request(
            self.proxy_port, "http://fake-pypi.test/simple/babel/",
            headers={"Proxy-Authorization": basic("agent", "client-secret")},
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload, b"hello")


class ConfigTests(unittest.TestCase):
    """load_config validation, plus the two pure helpers."""

    def assert_config_error(self, env: dict, message_part: str):
        with self.assertRaises(proxy.ConfigError) as raised:
            proxy.load_config(env)
        self.assertIn(message_part, str(raised.exception))

    def test_allowlist_is_required(self):
        self.assert_config_error({}, "WEB_ALLOWED_HOSTS is not set")

    def test_empty_allowlist_refused(self):
        self.assert_config_error({"WEB_ALLOWED_HOSTS": "  ,  "}, "empty")

    def test_wildcards_refused(self):
        self.assert_config_error({"WEB_ALLOWED_HOSTS": "*.pypi.org"}, "bare hostname")

    def test_scheme_or_port_in_an_entry_refused(self):
        self.assert_config_error({"WEB_ALLOWED_HOSTS": "https://pypi.org"}, "bare hostname")
        self.assert_config_error({"WEB_ALLOWED_HOSTS": "pypi.org:443"}, "bare hostname")

    def test_entries_are_lowercased(self):
        config = proxy.load_config({"WEB_ALLOWED_HOSTS": "PyPI.ORG,.Files.pythonhosted.org"})
        self.assertEqual(config.allowed_hosts, frozenset({"pypi.org", ".files.pythonhosted.org"}))

    def test_refused_hosts_default_and_override(self):
        config = proxy.load_config({"WEB_ALLOWED_HOSTS": "pypi.org"})
        self.assertEqual(config.refused_hosts, frozenset({"192.168.122.1", "10.0.2.2"}))
        config = proxy.load_config({"WEB_ALLOWED_HOSTS": "pypi.org", "WEB_REFUSED_HOSTS": "10.0.2.2"})
        self.assertEqual(config.refused_hosts, frozenset({"10.0.2.2"}))

    def test_bad_timeouts_and_port(self):
        self.assert_config_error(
            {"WEB_ALLOWED_HOSTS": "pypi.org", "PROXY_TUNNEL_IDLE_TIMEOUT": "0"}, "at least 1 second"
        )
        self.assert_config_error(
            {"WEB_ALLOWED_HOSTS": "pypi.org", "PROXY_PORT": "http"}, "not an integer"
        )

    def test_host_matched_semantics(self):
        def match(hosts, host):
            return proxy.host_matched(frozenset(hosts), host)

        self.assertTrue(match(["pypi.org"], "pypi.org"))
        self.assertTrue(match(["pypi.org"], "PYPI.org."))
        self.assertTrue(match([".example.com"], "a.b.example.com"))
        self.assertTrue(match([".example.com"], "example.com"))
        self.assertFalse(match([".example.com"], "notexample.com"))
        self.assertFalse(match(["pypi.org"], "x.pypi.org"))
        self.assertFalse(match(["pypi.org"], ""))
        self.assertFalse(match(["pypi.org"], "."))

    def test_parse_authority(self):
        self.assertEqual(proxy.parse_authority("pypi.org:443"), ("pypi.org", 443))
        self.assertEqual(proxy.parse_authority("[::1]:443"), ("::1", 443))
        self.assertIsNone(proxy.parse_authority("pypi.org"))
        self.assertIsNone(proxy.parse_authority("pypi.org:http"))
        self.assertIsNone(proxy.parse_authority("pypi.org:0"))
        self.assertIsNone(proxy.parse_authority("pypi.org:99999"))
        self.assertIsNone(proxy.parse_authority(":443"))
        self.assertIsNone(proxy.parse_authority("[::1]"))


if __name__ == "__main__":
    unittest.main()
