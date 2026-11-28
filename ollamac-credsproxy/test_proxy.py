"""Tests for the passthrough proxy. Run with `python -m unittest discover -v`
from this directory.

Each test starts a fake upstream (it records every request and serves canned
responses) plus a proxy instance pointed at it, then drives the proxy with
http.client so response bytes can be read incrementally.
"""

import http.client
import json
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
    header is delimited by closing the connection, like Ollama's NDJSON stream.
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


class ProxyTest(unittest.TestCase):
    """A proxy in open mode (no client token) against one fake upstream."""

    def setUp(self):
        self.upstream, upstream_port = start_fake_upstream(self.routes())
        self.environ = {
            "OLLAMA_API_KEY": "upstream-secret-key",
            "OLLAMA_UPSTREAM_URL": f"http://127.0.0.1:{upstream_port}",
        }
        self.proxy, self.proxy_port = start_proxy(self.environ)

    def tearDown(self):
        self.proxy.shutdown()
        self.proxy.server_close()
        self.upstream.shutdown()
        self.upstream.server_close()

    def routes(self):
        return {
            ("POST", "/api/chat"): (
                200,
                [("Content-Type", "application/x-ndjson")],
                [
                    (b'{"message":{"content":"Hel"},"done":false}\n', 0),
                    (b'{"message":{"content":"lo"},"done":false}\n', 0),
                    (b'{"message":{"content":"!"},"done":true}\n', 0),
                ],
            ),
        }

    def request(self, path="/api/chat", body=b'{"model":"m","messages":[]}', headers=None, method="POST"):
        """One full request/response against the proxy, response fully read."""
        headers = {"content-type": "application/json"} if headers is None else headers
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy_port, timeout=30)
        try:
            conn.request(method, path, body=body if method not in ("GET", "HEAD") else None, headers=headers)
            response = conn.getresponse()
            status, payload = response.status, response.read()
            headers_out = response.getheaders()
        finally:
            conn.close()
        return status, payload, headers_out

    def test_attaches_key_and_replaces_client_authorization(self):
        status, _, _ = self.request(headers={"authorization": "Bearer vm-placeholder"})
        self.assertEqual(status, 200)
        sent = self.upstream.requests[0]
        self.assertEqual(sent["headers"].get("Authorization"), "Bearer upstream-secret-key")

    def test_method_body_headers_and_query_pass_through(self):
        status, payload, _ = self.request(path="/api/chat?think=high", headers={"content-type": "application/json", "x-harness": "loom"})
        self.assertEqual(status, 200)
        sent = self.upstream.requests[0]
        self.assertEqual(sent["method"], "POST")
        self.assertEqual(sent["path"], "/api/chat?think=high")
        self.assertEqual(sent["body"], b'{"model":"m","messages":[]}')
        self.assertEqual(sent["headers"].get("content-type"), "application/json")
        self.assertEqual(sent["headers"].get("x-harness"), "loom")
        # the inbound Host is replaced by the upstream's
        self.assertEqual(sent["headers"].get("Host"), f"127.0.0.1:{self.upstream.server_address[1]}")
        # and the caller's own Authorization header never reaches the upstream
        self.assertIsNone(sent["headers"].get("authorization"))

    def test_response_streams_chunk_by_chunk(self):
        route = {
            ("POST", "/api/chat"): (
                200,
                [("Content-Type", "application/x-ndjson")],
                [(b'{"message":{"content":"one"},"done":false}\n', 0), (b'{"message":{"content":"two"},"done":true}\n', 0.8)],
            )
        }
        first = route[("POST", "/api/chat")][2][0][0]
        second = route[("POST", "/api/chat")][2][1][0]
        self.upstream.routes = route
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy_port, timeout=30)
        try:
            conn.request("POST", "/api/chat", body=b'{"model":"m"}', headers={"content-type": "application/json"})
            response = conn.getresponse()
            self.assertEqual(response.getheader("Content-Length"), None)
            started = time.monotonic()
            # blocks until exactly the first chunk is available: a proxy that
            # buffered the whole reply would only return here at EOF, so the
            # elapsed budget pins streaming down (the second chunk is written
            # 0.8s later)
            self.assertEqual(response.read(len(first)), first)
            self.assertLess(time.monotonic() - started, 0.6)
            rest = response.read()
        finally:
            conn.close()
        self.assertEqual(rest, second)

    def test_error_status_and_body_pass_through_unchanged(self):
        payload = json.dumps({"error": "rate limited"}).encode()
        self.upstream.routes = {
            ("POST", "/api/chat"): (429, [("Content-Type", "application/json"), ("Content-Length", str(len(payload)))], [(payload, 0)])
        }
        status, body, _ = self.request()
        self.assertEqual(status, 429)
        self.assertEqual(body, payload)  # the harness's own retry policy reacts to this
        self.assertEqual(len(self.upstream.requests), 1)

    def test_get_passes_through(self):
        self.upstream.routes = {("GET", "/api/chat"): (200, [("Content-Length", "2")], [(b"{}", 0)])}
        status, body, _ = self.request(body=None, method="GET")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"{}")
        self.assertEqual(self.upstream.requests[0]["method"], "GET")

    def test_allowlist_blocks_other_paths(self):
        status, body, _ = self.request(path="/api/ps")
        self.assertEqual(status, 403)
        self.assertIn("allowlist", json.loads(body)["error"])
        self.assertEqual(self.upstream.requests, [])
        status, _, _ = self.request(path="/v1/messages")
        self.assertEqual(status, 404)  # allowed by the list; the upstream decides what it means

    def test_upstream_url_path_prefix_is_prepended(self):
        # an upstream URL that carries a path forwards the request under it
        upstream, upstream_port = start_fake_upstream(
            {("POST", "/v1/api/chat"): (200, [("Content-Length", "2")], [(b"{}", 0)])}
        )
        extra, port = start_proxy(
            {"OLLAMA_API_KEY": "k", "OLLAMA_UPSTREAM_URL": f"http://127.0.0.1:{upstream_port}/v1/"}
        )
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
            conn.request("POST", "/api/chat", body=b"{}", headers={"content-type": "application/json"})
            response = conn.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(response.read(), b"{}")
            conn.close()
            self.assertEqual(upstream.requests[0]["path"], "/v1/api/chat")
        finally:
            extra.shutdown()
            extra.server_close()
            upstream.shutdown()
            upstream.server_close()

    def test_health_endpoint(self):
        status, body, _ = self.request(path="/health", method="GET")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"ok\n")
        self.assertEqual(self.upstream.requests, [])

    def test_overlong_body_refused_before_upstream(self):
        too_big = proxy.MAX_BODY_BYTES + 1
        status, body, _ = self.request(
            body=b"", headers={"content-type": "application/json", "Content-Length": str(too_big)}
        )
        self.assertEqual(status, 413)
        self.assertIn("cap", json.loads(body)["error"])
        self.assertEqual(self.upstream.requests, [])

    def test_upstream_unreachable_returns_502(self):
        self.environ["OLLAMA_UPSTREAM_URL"] = "http://127.0.0.1:1"  # nothing listens there
        dead, port = start_proxy(self.environ)
        try:
            self.proxy.shutdown()
            self.proxy.server_close()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
            conn.request("POST", "/api/chat", body=b"{}", headers={"content-type": "application/json"})
            response = conn.getresponse()
            self.assertEqual(response.status, 502)
            self.assertIn("upstream", json.loads(response.read())["error"])
            conn.close()
        finally:
            dead.shutdown()
            dead.server_close()


class ClientTokenTest(unittest.TestCase):
    """With PROXY_CLIENT_TOKEN set, only Bearer-<token> callers get through."""

    def setUp(self):
        self.upstream, upstream_port = start_fake_upstream({
            ("POST", "/api/chat"): (
                200,
                [("Content-Type", "application/x-ndjson")],
                [(b'{"message":{"content":"ok"},"done":true}\n', 0)],
            )
        })
        env = {
            "OLLAMA_API_KEY": "upstream-secret-key",
            "OLLAMA_UPSTREAM_URL": f"http://127.0.0.1:{upstream_port}",
            "PROXY_CLIENT_TOKEN": "vm-token-42",
        }
        self.proxy, self.proxy_port = start_proxy(env)

    def tearDown(self):
        self.proxy.shutdown()
        self.proxy.server_close()
        self.upstream.shutdown()
        self.upstream.server_close()

    def request(self, auth=None):
        headers = {"content-type": "application/json"}
        if auth is not None:
            headers["authorization"] = auth
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy_port, timeout=30)
        try:
            conn.request("POST", "/api/chat", body=b"{}", headers=headers)
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def test_missing_or_wrong_token_refused(self):
        self.assertEqual(self.request()[0], 401)
        self.assertEqual(self.request(auth="Bearer wrong")[0], 401)
        self.assertEqual(self.request(auth="Basic dXNlcjpwYXNz")[0], 401)
        self.assertEqual(self.upstream.requests, [])

    def test_right_token_forwarded_with_upstream_key(self):
        status, body = self.request(auth="Bearer vm-token-42")
        self.assertEqual(status, 200)
        self.assertIn(b"done", body)
        sent = self.upstream.requests[0]
        self.assertEqual(sent["headers"].get("Authorization"), "Bearer upstream-secret-key")
        self.assertEqual(sent["headers"].get("authorization"), None)  # client token replaced, not doubled

    def test_health_ignores_the_token(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy_port, timeout=30)
        conn.request("GET", "/health")
        response = conn.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(response.read(), b"ok\n")
        conn.close()


class ConfigTest(unittest.TestCase):
    def test_requires_a_key(self):
        with self.assertRaises(proxy.ConfigError):
            proxy.load_config({})

    def test_defaults(self):
        config = proxy.load_config({"OLLAMA_API_KEY": " k "})
        self.assertEqual(config.api_key, "k")
        self.assertEqual(config.upstream_scheme, "https")
        self.assertEqual(config.upstream_host, "ollama.com")
        self.assertEqual(config.upstream_port, 443)
        self.assertEqual(config.upstream_prefix, "")
        self.assertEqual(config.listen_port, 8080)
        self.assertEqual(config.upstream_timeout, 600)
        self.assertEqual(config.allowed_paths, frozenset({"/api/chat", "/v1/messages"}))
        self.assertIsNone(config.client_token)

    def test_rejects_bad_settings(self):
        for env in (
            {"OLLAMA_API_KEY": "k", "OLLAMA_UPSTREAM_URL": "ollama.com"},  # no scheme
            {"OLLAMA_API_KEY": "k", "PROXY_PORT": "x"},
            {"OLLAMA_API_KEY": "k", "PROXY_UPSTREAM_TIMEOUT": "0"},
            {"OLLAMA_API_KEY": "k", "PROXY_ALLOWED_PATHS": "api/chat"},  # no leading slash
        ):
            with self.assertRaises(proxy.ConfigError):
                proxy.load_config(env)

    def test_upstream_display_hides_default_ports(self):
        config = proxy.load_config({"OLLAMA_API_KEY": "k", "OLLAMA_UPSTREAM_URL": "https://gw.example.com/ollama/"})
        self.assertEqual(config.upstream_prefix, "/ollama")
        self.assertEqual(config.upstream_display, "https://gw.example.com/ollama")
        config = proxy.load_config({"OLLAMA_API_KEY": "k", "OLLAMA_UPSTREAM_URL": "http://gw.example.com:8080"})
        self.assertEqual(config.upstream_port, 8080)
        self.assertEqual(config.upstream_display, "http://gw.example.com:8080")


if __name__ == "__main__":
    unittest.main()
