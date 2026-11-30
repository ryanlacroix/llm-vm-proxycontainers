"""Tests for the git credentials proxy. Run with `python -m unittest discover -v`
from this directory.

Each test starts a fake upstream (it records every request and serves canned
responses) plus a proxy instance pointed at it, then drives the proxy with
http.client — plus a raw-socket helper for the two things http.client cannot
express: chunked request bodies and hand-built framing.
"""

import base64
import http.client
import json
import re
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import proxy


class FakeUpstreamHandler(BaseHTTPRequestHandler):
    """Record each request and answer from self.server.routes.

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


def raw_request(port: int, payload: bytes, timeout: float = 30) -> tuple[int, bytes]:
    """Send one hand-built HTTP/1.1 request; return (status, body).

    The reply is read to exactly Content-Length when the proxy declares one,
    otherwise to EOF (the proxy closes the connection when it does not).
    """
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.sendall(payload)
        head = b""
        while b"\r\n\r\n" not in head:
            part = sock.recv(65536)
            if not part:
                break
            head += part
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
        return status, body


def chunked_payload(path: str, chunks: list[bytes], headers: dict | None = None, method="POST") -> bytes:
    """A hand-built request with a chunked body, the way git pushes past
    http.postBuffer do (Content-Length impossible, Transfer-Encoding: chunked)."""
    head = f"{method} {path} HTTP/1.1\r\nHost: tests\r\nTransfer-Encoding: chunked\r\n"
    for name, value in (headers or {}).items():
        head += f"{name}: {value}\r\n"
    head += "\r\n"
    body = b"".join(f"{len(b):x}\r\n".encode("ascii") + b + b"\r\n" for b in chunks) + b"0\r\n\r\n"
    return head.encode("ascii") + body


def basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def pkt_line(payload: bytes) -> bytes:
    """One git pkt-line: 4 hex length bytes (counting themselves) + payload."""
    return f"{len(payload) + 4:04x}".encode("ascii") + payload


def push_body(*commands: bytes, flush: bool = True) -> bytes:
    """A receive-pack request body the way git builds it: "<old> <new> <ref>"
    pkt-lines (the first with capabilities after a NUL), flush-terminated,
    packfile trailer following."""
    body = b""
    for index, command in enumerate(commands):
        payload = command + b"\n"
        if index == 0:
            payload += b"\x00report-status-v2 side-band-64k agent=test/1"
        body += pkt_line(payload)
    if flush:
        body += b"0000"
    return body + b"PACKFILETRAILER"


INFO_REFS = ("GET", "/octo/hello.git/info/refs")
UPLOAD_PACK = ("POST", "/octo/hello.git/git-upload-pack")
RECEIVE_PACK = ("POST", "/octo/hello.git/git-receive-pack")


class ProxyTest(unittest.TestCase):
    """A proxy in open mode (no client token) against one fake upstream."""

    def setUp(self):
        self.upstream, upstream_port = start_fake_upstream(self.routes())
        self.environ = {
            "GITHUB_PAT": "upstream-secret-pat",
            "UPSTREAM_URL": f"http://127.0.0.1:{upstream_port}",
            "GITHUB_ALLOWED_REPOS": "octo/hello.git",
        }
        self.proxy, self.proxy_port = start_proxy(self.environ)

    def tearDown(self):
        self.proxy.shutdown()
        self.proxy.server_close()
        self.upstream.shutdown()
        self.upstream.server_close()

    def routes(self):
        stub = [(b"stub", 0)]
        return {
            INFO_REFS: (200, [("Content-Type", "application/x-git-upload-pack-advertisement"), ("Content-Length", "4")], stub),
            UPLOAD_PACK: (200, [("Content-Type", "application/x-git-upload-pack-result"), ("Content-Length", "4")], stub),
            RECEIVE_PACK: (200, [("Content-Type", "application/x-git-receive-pack-result"), ("Content-Length", "4")], stub),
        }

    def request(self, path=None, body=None, headers=None, method="GET"):
        """One full request/response against the proxy, response fully read."""
        path = path if path is not None else f"{INFO_REFS[1]}?service=git-upload-pack"
        headers = {"content-type": "application/x-git-upload-pack-request"} if headers is None else headers
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy_port, timeout=30)
        try:
            if method in ("GET", "HEAD"):
                conn.request(method, path, headers=headers)
            else:
                conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            status, payload = response.status, response.read()
            headers_out = dict(response.getheaders())
        finally:
            conn.close()
        return status, payload, headers_out

    # ---- repo allowlist and smart-HTTP shape --------------------------------

    def test_only_smart_http_shapes_pass(self):
        for bad_path in (
            "/octo/hello.git/objects/info/packs",          # dumb HTTP listing
            "/api/graphql",                                 # not a git path at all
            "/octo/hello.git/git-upload-pack/extra",        # four segments
            "/octo/hello.git",                              # missing endpoint
        ):
            status, _, _ = self.request(path=bad_path)
            self.assertEqual(status, 403, bad_path)
        self.assertEqual(self.upstream.requests, [])

    def test_info_refs_needs_exactly_one_valid_service(self):
        for bad_path in (
            "/octo/hello.git/info/refs",                    # dumb HTTP: no service
            "/octo/hello.git/info/refs?service=dumb",
            "/octo/hello.git/info/refs?service=git-shell",
            "/octo/hello.git/info/refs?service=git-upload-pack&service=git-receive-pack",
        ):
            status, _, _ = self.request(path=bad_path)
            self.assertEqual(status, 403, bad_path)
            self.assertIn("smart HTTP", json.loads(_)["error"])
        self.assertEqual(self.upstream.requests, [])
        status, _, _ = self.request(path="/octo/hello.git/info/refs?service=git-receive-pack")
        self.assertEqual(status, 200)

    def test_methods_are_pinned_to_endpoints(self):
        status, _, _ = self.request(path=INFO_REFS[1], method="POST", body=b"{")
        self.assertEqual(status, 403)
        status, _, _ = self.request(path=UPLOAD_PACK[1], method="GET")
        self.assertEqual(status, 403)  # GET /git-upload-pack is not a smart-HTTP shape
        self.assertEqual(self.upstream.requests, [])

    def test_repo_allowlist_blocks_other_repos(self):
        for other, method in (
            ("/octo/other.git/info/refs?service=git-upload-pack", "GET"),
            ("/other/hello.git/git-receive-pack", "POST"),
            ("/octocat/hello.git/git-upload-pack", "POST"),
        ):
            status, body, _ = self.request(path=other, method=method, body=b"{")
            self.assertEqual(status, 403, other)
            self.assertIn("not in this proxy's GITHUB_ALLOWED_REPOS", json.loads(body)["error"])
        self.assertEqual(self.upstream.requests, [])

    def test_short_form_is_canonicalized_and_case_matches(self):
        # "octo/hello" without .git, and mixed case, both reach the upstream as
        # the canonical path GitHub expects — no redirect in either direction.
        status, _, _ = self.request(path="/octo/hello/info/refs?service=git-upload-pack")
        self.assertEqual(status, 200)
        self.assertEqual(self.upstream.requests[0]["path"], "/octo/hello.git/info/refs?service=git-upload-pack")
        status, _, _ = self.request(path="/OCTO/Hello.GIT/info/refs?service=git-upload-pack")
        self.assertEqual(status, 200)
        self.assertEqual(self.upstream.requests[1]["path"], "/OCTO/Hello.git/info/refs?service=git-upload-pack")

    # ---- credentials --------------------------------------------------------

    def test_attaches_basic_upstream_token_and_drops_client_authorization(self):
        status, _, _ = self.request(method="POST", body=b"pack-req", path=UPLOAD_PACK[1],
                                    headers={"authorization": basic("publish", "vm-secret"),
                                             "user-agent": "git/2.45.0"})
        self.assertEqual(status, 200)
        sent = self.upstream.requests[0]
        expected = basic("x-access-token", "upstream-secret-pat")
        self.assertEqual(sent["headers"].get("Authorization"), expected)
        self.assertEqual(sent["headers"].get("authorization"), None)  # caller's replaced, not doubled
        self.assertEqual(sent["headers"].get("user-agent"), "git/2.45.0")
        self.assertEqual(sent["body"], b"pack-req")

    def test_no_authorization_header_when_caller_sent_none(self):
        status, _, _ = self.request(method="POST", body=b"pack")
        self.assertEqual(status, 200)
        sent = self.upstream.requests[0]
        self.assertEqual(sent["headers"].get("Authorization"), basic("x-access-token", "upstream-secret-pat"))

    # ---- bodies -------------------------------------------------------------

    def test_small_body_forwarded_intact_with_exact_length(self):
        body = b"PACK" + b"\x00" * 100 + b"trailer"
        status, _, _ = self.request(method="POST", path=RECEIVE_PACK[1], body=body,
                                    headers={"content-type": "application/x-git-receive-pack-request"})
        self.assertEqual(status, 200)
        sent = self.upstream.requests[0]
        self.assertEqual(sent["body"], body)
        self.assertEqual(sent["headers"].get("Content-Length"), str(len(body)))

    def test_large_body_spools_to_disk_and_stays_intact(self):
        # 256 * 36700 ≈ 9.4 MB, above the 8 MB in-memory spool threshold
        body = bytes(range(256)) * 36700
        status, _, _ = self.request(method="POST", path=RECEIVE_PACK[1], body=body,
                                    headers={"content-type": "application/x-git-receive-pack-request"})
        self.assertEqual(status, 200)
        sent = self.upstream.requests[0]
        self.assertEqual(sent["body"], body)
        self.assertEqual(sent["headers"].get("Content-Length"), str(len(body)))

    def test_chunked_body_is_dechunked_and_forwarded(self):
        chunks = [b"PK-ONE" * 300, b"PK-TWO" * 300]
        payload = chunked_payload(RECEIVE_PACK[1], chunks,
                                  headers={"content-type": "application/x-git-receive-pack-request"})
        status, resp_body = raw_request(self.proxy_port, payload)
        self.assertEqual(status, 200)
        self.assertEqual(resp_body, b"stub")
        sent = self.upstream.requests[0]
        expected = b"".join(chunks)
        self.assertEqual(sent["body"], expected)
        # the upstream always sees one Content-Length-delimited body
        self.assertEqual(sent["headers"].get("Content-Length"), str(len(expected)))
        self.assertIsNone(sent["headers"].get("Transfer-Encoding"))

    def test_declared_overlong_body_refused_before_upstream(self):
        env = {**self.environ, "MAX_BODY_BYTES": "1024"}
        extra, port = start_proxy(env)
        try:
            payload = (
                f"POST {RECEIVE_PACK[1]} HTTP/1.1\r\nHost: tests\r\n"
                f"Content-Length: 999999\r\n\r\n".encode()
            )
            status, body = raw_request(port, payload)
            self.assertEqual(status, 413)
            self.assertIn("cap", json.loads(body)["error"])
            self.assertEqual(self.upstream.requests, [])
        finally:
            extra.shutdown()
            extra.server_close()

    def test_real_overlong_body_refused_midstream(self):
        env = {**self.environ, "MAX_BODY_BYTES": "1024"}
        extra, port = start_proxy(env)
        try:
            payload = chunked_payload(RECEIVE_PACK[1], [b"x" * 700, b"x" * 700])
            status, body = raw_request(port, payload)
            self.assertEqual(status, 413)
            self.assertIn("cap", json.loads(body)["error"])
            self.assertEqual(self.upstream.requests, [])
        finally:
            extra.shutdown()
            extra.server_close()

    # ---- redirects ----------------------------------------------------------

    def test_upstream_redirect_becomes_local_502(self):
        self.upstream.routes = {
            INFO_REFS: (302, [("Location", "https://github.com/octo/hello")], []),
        }
        status, body, headers_out = self.request()
        self.assertEqual(status, 502)  # never relayed: following it would bypass the proxy
        self.assertIn("redirected", json.loads(body)["error"])
        self.assertNotIn("Location", headers_out)  # git gets no way around the proxy
        self.assertNotIn("location", {k.lower(): v for k, v in headers_out.items()})
        self.assertEqual(len(self.upstream.requests), 1)

    # ---- relay fidelity -----------------------------------------------------

    def test_response_streams_chunk_by_chunk(self):
        first, second = b"PACKHEAD", b"PACKREST"
        self.upstream.routes = {
            UPLOAD_PACK: (200, [("Content-Type", "application/x-git-upload-pack-result")],
                          [(first, 0), (second, 0.8)]),
        }
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy_port, timeout=30)
        try:
            conn.request("POST", UPLOAD_PACK[1], body=b"req", headers={"content-type": "application/x-git-upload-pack-request"})
            response = conn.getresponse()
            self.assertIsNone(response.getheader("Content-Length"))
            started = time.monotonic()
            self.assertEqual(response.read(len(first)), first)
            self.assertLess(time.monotonic() - started, 0.6)  # a buffering proxy would block until EOF
            rest = response.read()
        finally:
            conn.close()
        self.assertEqual(rest, second)

    def test_error_status_and_body_pass_through_unchanged(self):
        payload = json.dumps({"message": "Repository not found"}).encode()
        self.upstream.routes = {
            UPLOAD_PACK: (404, [("Content-Type", "application/json"), ("Content-Length", str(len(payload)))], [(payload, 0)]),
        }
        status, body, _ = self.request(method="POST", body=b"req")
        self.assertEqual(status, 404)
        self.assertEqual(body, payload)

    def test_expect_header_is_not_forwarded(self):
        status, _, _ = self.request(method="POST", body=b"req",
                                    headers={"content-type": "application/x-git-upload-pack-request",
                                             "expect": "100-continue"})
        self.assertEqual(status, 200)
        self.assertEqual(self.upstream.requests[0]["headers"].get("Expect"), None)

    def test_upstream_unreachable_returns_502(self):
        dead_url = "http://127.0.0.1:1"
        env = {**self.environ, "UPSTREAM_URL": dead_url}
        dead, port = start_proxy(env)
        try:
            self.proxy.shutdown()
            self.proxy.server_close()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
            conn.request("POST", UPLOAD_PACK[1], body=b"req", headers={"content-type": "application/x-git-upload-pack-request"})
            response = conn.getresponse()
            self.assertEqual(response.status, 502)
            self.assertIn("upstream", json.loads(response.read())["error"])
            conn.close()
        finally:
            dead.shutdown()
            dead.server_close()

    def test_health_endpoint(self):
        status, body, _ = self.request(path="/health", method="GET")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"ok\n")
        self.assertEqual(self.upstream.requests, [])


class ClientTokenTest(unittest.TestCase):
    """With PROXY_CLIENT_TOKEN set, the caller must present it — Bearer-style
    or (as git does, from the remote URL) as Basic credentials — and missing
    credentials get GitHub's own 401 challenge."""

    def setUp(self):
        self.upstream, upstream_port = start_fake_upstream({
            UPLOAD_PACK: (200, [("Content-Type", "application/x-git-upload-pack-result"), ("Content-Length", "4")], [(b"stub", 0)]),
        })
        env = {
            "GITHUB_PAT": "upstream-secret-pat",
            "UPSTREAM_URL": f"http://127.0.0.1:{upstream_port}",
            "GITHUB_ALLOWED_REPOS": "octo/hello.git",
            "PROXY_CLIENT_TOKEN": "vm-token-42",
        }
        self.proxy, self.proxy_port = start_proxy(env)

    def tearDown(self):
        self.proxy.shutdown()
        self.proxy.server_close()
        self.upstream.shutdown()
        self.upstream.server_close()

    def request(self, auth=None):
        headers = {"content-type": "application/x-git-upload-pack-request"}
        if auth is not None:
            headers["authorization"] = auth
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy_port, timeout=30)
        try:
            conn.request("POST", UPLOAD_PACK[1], body=b"req", headers=headers)
            response = conn.getresponse()
            return response.status, response.read(), dict(response.getheaders())
        finally:
            conn.close()

    def test_missing_or_wrong_token_gets_a_401_challenge(self):
        for auth in (None, "Bearer wrong", basic("publish", "not-it"), "Digest abc"):
            status, _, headers = self.request(auth=auth)
            self.assertEqual(status, 401, auth)
            self.assertEqual(headers.get("WWW-Authenticate"), 'Basic realm="github-credsproxy"')
        self.assertEqual(self.upstream.requests, [])

    def test_basic_credentials_from_the_remote_url_are_accepted(self):
        status, _, _ = self.request(auth=basic("publish", "vm-token-42"))
        self.assertEqual(status, 200)
        sent = self.upstream.requests[0]
        self.assertEqual(sent["headers"].get("Authorization"), basic("x-access-token", "upstream-secret-pat"))
        self.assertIsNone(sent["headers"].get("authorization"))  # client token replaced, not doubled

    def test_bearer_token_is_accepted_too(self):
        status, _, _ = self.request(auth="Bearer vm-token-42")
        self.assertEqual(status, 200)

    def test_health_ignores_the_token(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy_port, timeout=30)
        conn.request("GET", "/health")
        response = conn.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(response.read(), b"ok\n")
        conn.close()


class ProtectedRefsTest(unittest.TestCase):
    """With GITHUB_PROTECTED_REFS set, the receive-pack command list is parsed
    before the upstream is contacted: pushes touching a protected ref get a
    local 403, non-protected branches pass through intact, and push bodies
    that cannot be parsed are refused outright (fail closed)."""

    OLD = b"1" * 40
    NEW = b"2" * 40
    ZERO = b"0" * 40  # create when old is all-zero, delete when new is

    def setUp(self):
        self.upstream, upstream_port = start_fake_upstream({
            RECEIVE_PACK: (
                200,
                [("Content-Type", "application/x-git-receive-pack-result"), ("Content-Length", "4")],
                [(b"stub", 0)],
            ),
        })
        self.environ = {
            "GITHUB_PAT": "upstream-secret-pat",
            "UPSTREAM_URL": f"http://127.0.0.1:{upstream_port}",
            "GITHUB_ALLOWED_REPOS": "octo/hello.git",
            "GITHUB_PROTECTED_REFS": "main,refs/heads/release/*",
        }
        self.proxy, self.proxy_port = start_proxy(self.environ)

    def tearDown(self):
        self.proxy.shutdown()
        self.proxy.server_close()
        self.upstream.shutdown()
        self.upstream.server_close()

    def push(self, body: bytes, port: int | None = None):
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.proxy_port if port is None else port, timeout=30
        )
        try:
            conn.request("POST", RECEIVE_PACK[1], body=body,
                         headers={"content-type": "application/x-git-receive-pack-request"})
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def test_push_updating_main_is_refused_before_the_upstream(self):
        status, reply = self.push(push_body(self.OLD + b" " + self.NEW + b" refs/heads/main"))
        self.assertEqual(status, 403)
        self.assertIn("protected ref refs/heads/main", json.loads(reply)["error"])
        self.assertEqual(self.upstream.requests, [])

    def test_creating_and_deleting_main_are_refused(self):
        for body in (
            push_body(self.ZERO + b" " + self.NEW + b" refs/heads/main"),  # create
            push_body(self.OLD + b" " + self.ZERO + b" refs/heads/main"),  # delete
        ):
            status, _ = self.push(body)
            self.assertEqual(status, 403)
        self.assertEqual(self.upstream.requests, [])

    def test_pattern_globs_apply_to_the_ref_namespace(self):
        status, _ = self.push(push_body(self.OLD + b" " + self.NEW + b" refs/heads/release/1.0"))
        self.assertEqual(status, 403)
        status, _ = self.push(push_body(self.OLD + b" " + self.NEW + b" refs/heads/releases/1.0"))
        self.assertEqual(status, 200)  # "release/*" does not match "releases/*"

    def test_multi_ref_push_with_one_protected_ref_is_refused(self):
        body = push_body(
            self.OLD + b" " + self.NEW + b" refs/heads/feature-a",
            self.OLD + b" " + self.NEW + b" refs/heads/main",
        )
        status, reply = self.push(body)
        self.assertEqual(status, 403)
        self.assertIn("refs/heads/main", json.loads(reply)["error"])
        self.assertEqual(self.upstream.requests, [])

    def test_push_to_non_protected_branches_is_forwarded_intact(self):
        body = push_body(self.OLD + b" " + self.NEW + b" refs/heads/feature-long-name")
        status, _ = self.push(body)
        self.assertEqual(status, 200)
        sent = self.upstream.requests[0]
        self.assertEqual(sent["body"], body)
        self.assertEqual(sent["headers"].get("Content-Length"), str(len(body)))

    def test_shallow_push_lines_do_not_hide_the_command_list(self):
        # git sends shallow advertisements as pkt-lines before the commands
        body = pkt_line(b"shallow " + self.OLD) \
            + push_body(self.OLD + b" " + self.NEW + b" refs/heads/main")
        status, _ = self.push(body)
        self.assertEqual(status, 403)
        self.assertEqual(self.upstream.requests, [])

    def test_unparseable_push_bodies_are_refused(self):
        for body in (
            b"not pkt framing",                                     # no pkt framing at all
            pkt_line(self.OLD + b" refs/heads/main"),               # two fields, and no flush
            pkt_line(b"push-cert\x00" + b"CERT"),                   # signed push packet
        ):
            status, reply = self.push(body)
            self.assertEqual(status, 403, body[:40])
            self.assertIn("could not parse", json.loads(reply)["error"])
        self.assertEqual(self.upstream.requests, [])

    def test_pushes_pass_when_protected_refs_are_unset(self):
        env = dict(self.environ)
        env.pop("GITHUB_PROTECTED_REFS")
        extra, port = start_proxy(env)
        try:
            status, _ = self.push(push_body(self.OLD + b" " + self.NEW + b" refs/heads/main"), port=port)
            self.assertEqual(status, 200)
            self.assertEqual(len(self.upstream.requests), 1)
        finally:
            extra.shutdown()
            extra.server_close()


class ConfigTest(unittest.TestCase):
    def test_requires_pat_and_repos(self):
        with self.assertRaises(proxy.ConfigError):
            proxy.load_config({})
        with self.assertRaises(proxy.ConfigError):
            proxy.load_config({"GITHUB_PAT": "p"})
        with self.assertRaises(proxy.ConfigError):
            proxy.load_config({"GITHUB_PAT": "p", "GITHUB_ALLOWED_REPOS": "  ,  "})

    def test_defaults(self):
        config = proxy.load_config({"GITHUB_PAT": " p ", "GITHUB_ALLOWED_REPOS": "Octo/Hello.GIT"})
        self.assertEqual(config.github_pat, "p")
        self.assertEqual(config.github_username, "x-access-token")
        self.assertEqual(config.upstream_scheme, "https")
        self.assertEqual(config.upstream_host, "github.com")
        self.assertEqual(config.upstream_port, 443)
        self.assertEqual(config.upstream_prefix, "")
        self.assertEqual(config.listen_port, 8080)
        self.assertEqual(config.upstream_timeout, 600)
        self.assertEqual(config.max_body_bytes, 1024 * 1024 * 1024)
        self.assertEqual(config.allowed_repos, frozenset({"octo/hello"}))
        self.assertEqual(config.protected_refs, ())
        self.assertIsNone(config.client_token)

    def test_token_header_is_basic_with_username(self):
        config = proxy.load_config({"GITHUB_PAT": "p", "GITHUB_ALLOWED_REPOS": "o/r",
                                    "GITHUB_USERNAME": "ci-bot"})
        self.assertEqual(config.upstream_authorization, basic("ci-bot", "p"))

    def test_repos_are_normalized(self):
        config = proxy.load_config({"GITHUB_PAT": "p", "GITHUB_ALLOWED_REPOS": " octo/hello.git , OCTO/world "})
        self.assertEqual(config.allowed_repos, frozenset({"octo/hello", "octo/world"}))

    def test_dot_git_is_only_a_suffix(self):
        # "myrepo.github.io" is a repo name, not a ".git" prefix to strip
        config = proxy.load_config({"GITHUB_PAT": "p", "GITHUB_ALLOWED_REPOS": "octo/myrepo.github.io"})
        self.assertEqual(config.allowed_repos, frozenset({"octo/myrepo.github.io"}))

    def test_rejects_bad_settings(self):
        for env in (
            {"GITHUB_PAT": "p", "GITHUB_ALLOWED_REPOS": "owner"},        # no repo half
            {"GITHUB_PAT": "p", "GITHUB_ALLOWED_REPOS": "owner/"},       # empty repo
            {"GITHUB_PAT": "p", "GITHUB_ALLOWED_REPOS": "owner/repo/x"}, # too many segments
            {"GITHUB_PAT": "p", "UPSTREAM_URL": "github.com"},           # no scheme
            {"GITHUB_PAT": "p", "PROXY_PORT": "x"},
            {"GITHUB_PAT": "p", "PROXY_UPSTREAM_TIMEOUT": "0"},
            {"GITHUB_PAT": "p", "MAX_BODY_BYTES": "zero"},
        ):
            with self.assertRaises(proxy.ConfigError):
                proxy.load_config(env)

    def test_protected_refs_default_to_unset_and_are_canonicalized(self):
        config = proxy.load_config({"GITHUB_PAT": "p", "GITHUB_ALLOWED_REPOS": "o/r"})
        self.assertEqual(config.protected_refs, ())
        config = proxy.load_config({
            "GITHUB_PAT": "p", "GITHUB_ALLOWED_REPOS": "o/r",
            "GITHUB_PROTECTED_REFS": " main , heads/dev , refs/heads/release/* ",
        })
        self.assertEqual(
            config.protected_refs,
            ("refs/heads/main", "refs/heads/dev", "refs/heads/release/*"),
        )

    def test_parse_push_commands(self):
        update = pkt_line(b"1" * 40 + b" " + b"2" * 40 + b" refs/heads/x\n\x00caps agent=t")
        with_flush = update + b"0000"
        self.assertEqual(proxy._parse_push_commands(with_flush), [(b"1" * 40, b"2" * 40, b"refs/heads/x")])
        self.assertEqual(proxy._parse_push_commands(b"0000"), [])          # flush only, no commands
        self.assertIsNone(proxy._parse_push_commands(update))              # missing flush pkt
        self.assertIsNone(proxy._parse_push_commands(b"zzzz"))             # non-hex length
        self.assertIsNone(proxy._parse_push_commands(pkt_line(b"")))       # empty pkt

    def test_parse_git_path_shape(self):
        self.assertEqual(proxy.parse_git_path("/o/r.git/info/refs"), ("o", "r", "info/refs"))
        self.assertEqual(proxy.parse_git_path("/o/r/git-upload-pack"), ("o", "r", "git-upload-pack"))
        self.assertIsNone(proxy.parse_git_path("/o/r.git/objects/info/packs"))
        self.assertIsNone(proxy.parse_git_path("/o/r.git"))
        self.assertIsNone(proxy.parse_git_path("/health"))


if __name__ == "__main__":
    unittest.main()
