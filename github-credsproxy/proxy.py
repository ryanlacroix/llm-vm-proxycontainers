"""github-credsproxy: the credential-keeping proxy for git over GitHub HTTPS.

This container runs OUTSIDE the agent VM. Git inside the VM points its remotes
at this proxy instead of straight at GitHub; the proxy attaches the personal
access token — held only in the container's environment — as the Basic
credential, and forwards everything else on the git smart-HTTP protocol
(method, query, headers, packfile bodies) unchanged, streaming the reply back
as it arrives. The VM then holds no GitHub secret: its remote URLs carry a
placeholder, or the optional proxy-only client token (PROXY_CLIENT_TOKEN).

Standard library only; the container starts it as `python -u proxy.py`.

Environment (GITHUB_PAT and GITHUB_ALLOWED_REPOS are required):

  GITHUB_PAT             the personal access token, attached as the password of
                         an "Authorization: Basic <user>:<pat>" on every request
                         (that is the scheme GitHub's git smart-HTTP speaks).
                         Whatever the caller sent in Authorization is dropped —
                         the VM cannot smuggle credentials through.
  GITHUB_USERNAME        the Basic username paired with the token; GitHub's git
                         endpoint ignores it, default "x-access-token".
  GITHUB_ALLOWED_REPOS   comma-separated "owner/repo" entries (".git" optional,
                         e.g. "octocat/hello-world.git,octocat/spoon-knife").
                         Only paths naming one of these repos are forwarded, so
                         a compromised VM can spend the token on these repos
                         only, and only on git's fetch/push endpoints.
  GITHUB_PROTECTED_REFS  optional fnmatch patterns of git refs that push
                         commands may not touch, e.g. "main,refs/heads/release/*"
                         ("main" means refs/heads/main). The command list at the
                         head of every git-receive-pack body is parsed before the
                         upstream is contacted; pushes creating, updating or
                         deleting a matching ref are refused with a local 403,
                         and a body that cannot be parsed is refused outright
                         (fail closed). Unset: every push is forwarded unchanged.
  UPSTREAM_URL           where requests are forwarded, default
                         https://github.com (overridable mainly for tests).
  PROXY_PORT             the listen port, default 8080.
  PROXY_CLIENT_TOKEN     when set, callers must authenticate with it as either
                         "Authorization: Bearer <token>" or — the way git does
                         it when the token is embedded in the remote URL —
                         "Authorization: Basic <user>:<token>". A request
                         without it gets a 401 challenge, mirroring GitHub, so
                         git retries with its configured credentials instead
                         of surfacing a foreign-looking error.
  PROXY_UPSTREAM_TIMEOUT upstream socket timeout in seconds, default 600.
  MAX_BODY_BYTES         request-body cap in bytes, default 1 GiB. Pushes are
                         packfiles; small ones flow through memory, larger ones
                         spool to disk before the upstream is touched.

Only the four git smart-HTTP shapes are forwarded (GET /info/refs?service=...,
POST /git-upload-pack, POST /git-receive-pack under one allowed owner/repo.git
each); anything else gets 403, so the token cannot reach the REST API, the web
UI, or other repos. Repo paths are canonicalized ("owner/repo" gains ".git" on
the way upstream) so no redirect ever offers git a way around the proxy; an
upstream 3xx that still occurs is converted to a local 502 error. Request
bodies are spooled: chunked packfile pushes over http.postBuffer are
de-chunked and re-sent with an exact Content-Length, without loading them
whole into RAM. The /health endpoint (GET or HEAD) is answered locally so the
container healthcheck needs no token.
"""

from __future__ import annotations

import base64
import fnmatch
import hmac
import http.client
import json
import os
import signal
import socket
import ssl
import sys
import tempfile
import threading
import time
import traceback
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

DEFAULT_UPSTREAM_URL = "https://github.com"
DEFAULT_PORT = "8080"
DEFAULT_TIMEOUT = "600"
DEFAULT_GITHUB_USERNAME = "x-access-token"
DEFAULT_MAX_BODY_BYTES = 1024 * 1024 * 1024  # 1 GiB of packfile is plenty
MAX_SPOOL_MEMORY = 8 * 1024 * 1024           # bodies larger than this hit disk
MAX_PUSH_COMMAND_SCAN = 256 * 1024           # receive-pack command list lives at the body's head
STREAM_CHUNK = 16 * 1024

# The four shapes of git's smart-HTTP protocol, and the method each takes.
GIT_ENDPOINTS = {
    "info/refs": "GET",
    "git-upload-pack": "POST",
    "git-receive-pack": "POST",
}
SERVICES = ("git-upload-pack", "git-receive-pack")

# Hop-by-hop headers are never forwarded in either direction; among them the
# ones the proxy must rewrite itself on the way out: host, authorization and
# content-length. "expect" is dropped so upstreams never get to gate a request
# the proxy has already accepted; date/server are dropped so the proxy's own
# are not doubled.
HOP_BY_HOP = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade",
    "host", "authorization", "content-length", "date", "server", "expect",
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


def parse_git_path(path: str) -> tuple[str, str, str] | None:
    """Split "/owner/repo.git/info/refs" or "/owner/repo.git/git-upload-pack"
    into ("owner", "repo", endpoint); endpoint is "info/refs", "git-upload-pack"
    or "git-receive-pack".

    Returns None when the path is not one of the four git smart-HTTP shapes.
    The ".git" suffix is optional and stripped; the upstream path is always
    rebuilt in canonical form, so a client using the shorter form never meets
    a redirect.
    """
    segments = [s for s in path.split("?")[0].split("/") if s]
    # The discovery URL is four segments ("/o/r.git/info/refs"); the two pack
    # endpoints are three ("/o/r.git/git-upload-pack" and "git-receive-pack").
    if len(segments) == 4 and segments[2] == "info" and segments[3] == "refs":
        owner, repo_file, endpoint = segments[0], segments[1], "info/refs"
    elif len(segments) == 3:
        owner, repo_file, endpoint = segments
    else:
        return None
    if endpoint not in GIT_ENDPOINTS:
        return None
    repo = repo_file[:-4] if repo_file.lower().endswith(".git") else repo_file
    if not owner or not repo:
        return None
    return owner, repo, endpoint


def _parse_push_commands(head: bytes) -> list[tuple[str, str, str]] | None:
    """Parse the command list at the head of a git-receive-pack request body.

    The client sends pkt-lines "<old-sha> <new-sha> <refname>" — the first one
    with client capabilities appended after a NUL — and flush-terminates the
    list; pushes from shallow clones lead with "shallow <sha>" pkt-lines
    before it. Returns (old, new, refname) tuples in order, [] for a push
    that carries no command, or None when the head does not parse (truncated,
    non-hex length, unexpected packet, or a push certificate): the caller
    refuses such bodies outright.
    """
    commands: list[tuple[str, str, str]] = []
    pos = 0
    while pos + 4 <= len(head):
        try:
            pkt_len = int(head[pos:pos + 4], 16)
        except ValueError:
            return None
        if pkt_len == 0:  # flush pkt: the command list is complete
            return commands
        if pkt_len < 4 or pos + pkt_len > len(head):
            return None
        payload = head[pos + 4:pos + pkt_len]
        pos += pkt_len
        if payload.startswith(b"push-cert\x00"):
            return None  # signed pushes: refuse rather than inspect half blind
        text = payload.split(b"\x00", 1)[0].rstrip(b"\r\n").decode("utf-8", "surrogateescape")
        if text.startswith("shallow "):
            continue  # shallow advertisement, not a command
        parts = text.split(" ")
        if len(parts) != 3:
            return None
        old, new, refname = parts
        if len(old) != 40 or len(new) != 40:
            return None
        try:
            int(old, 16)
            int(new, 16)
        except ValueError:
            return None
        if not refname.startswith("refs/"):
            return None
        commands.append((old, new, refname))
    return None  # the scan window ran out without a flush pkt


@dataclass
class Config:
    github_pat: str
    github_username: str
    upstream_scheme: str
    upstream_host: str
    upstream_port: int
    upstream_prefix: str  # the path part of the upstream URL ('' at the root)
    allowed_repos: frozenset  # lowercased "owner/repo", ".git" already stripped
    protected_refs: tuple[str, ...]  # fnmatch patterns of push refs refused locally; () = every push forwarded
    client_token: str | None  # None: open mode, any reachable caller may use the token
    listen_port: int
    upstream_timeout: int
    max_body_bytes: int

    @property
    def upstream_display(self) -> str:
        default = 443 if self.upstream_scheme == "https" else 80
        host = self.upstream_host if self.upstream_port == default else f"{self.upstream_host}:{self.upstream_port}"
        return f"{self.upstream_scheme}://{host}{self.upstream_prefix}"

    @property
    def upstream_authorization(self) -> str:
        """The Basic header attached to every forwarded request."""
        pair = f"{self.github_username}:{self.github_pat}".encode("utf-8")
        return "Basic " + base64.b64encode(pair).decode("ascii")


def load_config(environ: dict | None = None) -> Config:
    """Read the environment into a Config; raise ConfigError with a plain note."""
    env = os.environ if environ is None else environ

    def setting(name: str, default: str | None) -> str | None:
        value = env.get(name)
        value = value.strip() if isinstance(value, str) else ""
        return value if value else default

    github_pat = setting("GITHUB_PAT", None)
    if not github_pat:
        raise ConfigError("GITHUB_PAT is not set: the proxy has no token to attach")

    github_username = setting("GITHUB_USERNAME", DEFAULT_GITHUB_USERNAME)

    upstream = setting("UPSTREAM_URL", DEFAULT_UPSTREAM_URL)
    parts = urlsplit(upstream)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConfigError(f"UPSTREAM_URL={upstream!r} needs a scheme and host, e.g. {DEFAULT_UPSTREAM_URL}")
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

    max_body = setting("MAX_BODY_BYTES", str(DEFAULT_MAX_BODY_BYTES))
    try:
        max_body = int(max_body)
    except ValueError:
        raise ConfigError(f"MAX_BODY_BYTES={max_body!r} is not an integer") from None
    if max_body < 1:
        raise ConfigError(f"MAX_BODY_BYTES={max_body} must be at least 1 byte")

    raw_repos = setting("GITHUB_ALLOWED_REPOS", None)
    if not raw_repos:
        raise ConfigError("GITHUB_ALLOWED_REPOS is not set: the proxy would forward nothing")
    allowed_repos = set()
    for entry in raw_repos.split(","):
        entry = entry.strip().lower()
        if not entry:
            continue
        if entry.endswith(".git"):  # suffix only: "myrepo.github.io" must survive
            entry = entry[:-4]
        owner, _, repo = entry.partition("/")
        owner, repo = owner.strip(), repo.strip()
        if not owner or not repo or "/" in repo or " " in f"{owner}{repo}":
            raise ConfigError(
                f"GITHUB_ALLOWED_REPOS entry {entry!r} is not \"owner/repo\""
                " (with or without a .git suffix)"
            )
        allowed_repos.add(f"{owner}/{repo}")
    if not allowed_repos:
        raise ConfigError("GITHUB_ALLOWED_REPOS is empty: the proxy would forward nothing")

    protected_refs: tuple[str, ...] = ()
    raw_protected = setting("GITHUB_PROTECTED_REFS", None)
    if raw_protected:
        patterns = []
        for entry in raw_protected.split(","):
            entry = entry.strip()
            if not entry:
                continue
            # "main" and "heads/dev" are shorthands for their refs/ form;
            # git refnames are case-sensitive, so case is preserved
            if entry.startswith("refs/"):
                pass
            elif entry.startswith("heads/"):
                entry = "refs/" + entry
            else:
                entry = "refs/heads/" + entry
            patterns.append(entry)
        protected_refs = tuple(patterns)

    return Config(
        github_pat=github_pat,
        github_username=github_username,
        upstream_scheme=scheme,
        upstream_host=host,
        upstream_port=port,
        upstream_prefix=prefix,
        allowed_repos=frozenset(allowed_repos),
        protected_refs=protected_refs,
        client_token=setting("PROXY_CLIENT_TOKEN", None),
        listen_port=listen_port,
        upstream_timeout=timeout,
        max_body_bytes=max_body,
    )


def make_handler(config: Config) -> type[BaseHTTPRequestHandler]:
    """Bind a Config to a fresh Handler class — one per server (tests make several)."""

    class Handler(PassthroughHandler):
        pass

    Handler.config = config
    return Handler


class PassthroughHandler(BaseHTTPRequestHandler):
    """Relay one request: check it against the repo list and client token, add
    the Basic credential, send it upstream, and stream the reply back."""

    config: Config | None = None
    protocol_version = "HTTP/1.1"
    server_version = "github-credsproxy/1.0"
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

            parsed = parse_git_path(path_only)
            if parsed is None:
                status = 403
                self._send_json_error(
                    403,
                    "credsproxy: path {path_only} is not a git smart-HTTP request"
                    " (/owner/repo.git/info/refs, /git-upload-pack or /git-receive-pack)"
                    .format(path_only=path_only),
                )
                return
            owner, repo, endpoint = parsed
            allowed = f"{owner.lower()}/{repo.lower()}"
            if allowed not in self.config.allowed_repos:
                status = 403
                self._send_json_error(403, f"credsproxy: repo {owner}/{repo} is not in this proxy's GITHUB_ALLOWED_REPOS")
                return
            if self.command != GIT_ENDPOINTS[endpoint]:
                status = 403
                self._send_json_error(403, f"credsproxy: {self.command} is not accepted on /{endpoint}")
                return
            if endpoint == "info/refs":
                query = path.split("?", 1)[1] if "?" in path else ""
                services = parse_qs(query).get("service", [])
                if len(services) != 1 or services[0] not in SERVICES:
                    status = 403
                    self._send_json_error(
                        403,
                        "credsproxy: only smart HTTP is forwarded"
                        f" (info/refs needs one ?service={' or '.join(SERVICES)})",
                    )
                    return
                service_param = services[0]

            if self.config.client_token and not self._token_ok():
                status = 401
                self._send_challenge()
                return

            body = self._read_body()
            if endpoint == "git-receive-pack" and self.config.protected_refs:
                self._enforce_protected_refs(body, self.config.protected_refs)
            config = self.config
            canonical = f"/{owner}/{repo}.git/{endpoint}"
            if endpoint == "info/refs":
                canonical += f"?service={service_param}"  # the validated service must travel upstream
            upstream_path = (
                f"{config.upstream_prefix.rstrip('/')}{canonical}" if config.upstream_prefix else canonical
            )
            conn = self._upstream_connection()
            try:
                conn.request(
                    self.command, upstream_path, body=body,
                    headers={**self._upstream_headers(), "Content-Length": str(self._body_size)},
                )
                response = conn.getresponse()
            except (socket.timeout, TimeoutError):
                status = 504
                self._send_json_error(504, "credsproxy: the upstream timed out")
                return
            except (OSError, http.client.HTTPException) as e:
                status = 502
                self._send_json_error(502, f"credsproxy: could not reach the upstream: {_brief(e)}")
                return

            # Never hand git a redirect: following one would send it straight to
            # github.com around this proxy (and its injected credential). With
            # canonical paths upstream this should not happen; if it does, fail
            # loudly, showing the Location the client must have wrongly used.
            if response.status in (301, 302, 303, 307, 308):
                status = 502
                self._send_json_error(
                    502,
                    "credsproxy: the upstream redirected to"
                    f" {_brief_redirect(response.getheader('Location') or '<no Location>')};"
                    " use the canonical remote URL (http://proxy/<owner>/<repo>.git)"
                    " and keep http.followRedirects off",
                )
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
        scheme = scheme.lower()
        value = value.strip()
        if scheme == "bearer":  # curl-style, handy for smoke tests
            candidate = value
        elif scheme == "basic":  # git-style, from the token embedded in the URL
            try:
                decoded = base64.b64decode(value, validate=True).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                return False
            # git sends "username:token"; only the password half is the proxy's
            candidate = decoded.partition(":")[2] if ":" in decoded else decoded
        else:
            return False
        return hmac.compare_digest(candidate, self.config.client_token)

    def _read_body(self) -> tempfile.SpooledTemporaryFile:
        """Spool the request body to memory (then disk), enforcing the byte cap.

        The body is fully consumed before the upstream is touched — a push can
        be refused with 413 without any of it ever reaching GitHub. Chunked
        bodies are de-chunked, so the upstream always receives one
        Content-Length-delimited body.
        """
        spool = tempfile.SpooledTemporaryFile(max_size=MAX_SPOOL_MEMORY)
        written = 0
        for chunk in self._body_chunks():
            written += len(chunk)
            if written > self.config.max_body_bytes:
                raise _RequestError(413, f"credsproxy: request body is above the {self.config.max_body_bytes} byte cap")
            spool.write(chunk)
        spool.seek(0)
        self._body_size = written
        return spool

    def _body_chunks(self):
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            while True:
                line = self.rfile.readline(1024)
                try:
                    size = int(line.split(b";", 1)[0].strip(), 16)
                except ValueError:
                    raise _RequestError(400, "credsproxy: malformed chunked request body") from None
                if size == 0:
                    while self.rfile.readline(1024) not in (b"\r\n", b"\n", b""):
                        pass  # consume and discard trailers until the blank line
                    return
                yield self._read_exact(size)
                self.rfile.readline(1024)  # the CRLF that follows each chunk
        raw = self.headers.get("Content-Length")
        if raw is None:
            return
        try:
            length = int(raw)
        except ValueError:
            raise _RequestError(400, "credsproxy: Content-Length is not an integer") from None
        if length < 0:
            raise _RequestError(400, "credsproxy: Content-Length is negative")
        if length > self.config.max_body_bytes:
            raise _RequestError(
                413, f"credsproxy: request body is above the {self.config.max_body_bytes} byte cap"
            )
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise _RequestError(400, "credsproxy: the request body ended early")
            remaining -= len(chunk)
            yield chunk

    def _read_exact(self, length: int) -> bytes:
        chunks, remaining = [], length
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise _RequestError(400, "credsproxy: the request body ended early")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _enforce_protected_refs(
        self, spool: tempfile.SpooledTemporaryFile, protected: tuple[str, ...]
    ) -> None:
        """Refuse a push whose command list touches a protected ref.

        The body is already fully spooled and the client token checked, so
        nothing has gone upstream: the pkt-line command list at the head of
        the git-receive-pack body can be inspected, and a push that creates,
        updates or deletes a matching ref is answered with a local 403 before
        any of it reaches GitHub. Bodies whose command list cannot be parsed
        are refused outright — the proxy never forwards a push it could not
        inspect.
        """
        commands = _parse_push_commands(spool.read(MAX_PUSH_COMMAND_SCAN))
        spool.seek(0)
        if commands is None:
            raise _RequestError(
                403,
                "credsproxy: could not parse the push's command list, so"
                f" protected refs ({', '.join(protected)}) are enforced"
                " all-or-nothing: push refused",
            )
        for _, _, refname in commands:
            for pattern in protected:
                if fnmatch.fnmatchcase(refname, pattern):
                    raise _RequestError(
                        403,
                        "credsproxy: push to protected ref "
                        f"{refname} (pattern {pattern}) is refused;"
                        " push to a non-protected branch instead",
                    )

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
        headers["Authorization"] = self.config.upstream_authorization
        return headers

    def _relay(self, response: http.client.HTTPResponse) -> int:
        """Send the upstream reply's status and headers, then stream its body back.

        Bodies with a declared length are copied length-delimited; bodies
        without one (GitHub streams large packfiles chunked) are forwarded
        block by block the moment they arrive and delimited to the caller by
        closing the socket.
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

    def _send_challenge(self) -> None:
        """401 with a Basic challenge, mirroring GitHub — so git retries with
        its configured credentials (the token in the remote URL) on its own."""
        body = b"github-credsproxy: missing or wrong client token\n"
        self.send_response(401, "Unauthorized")
        self.send_header("WWW-Authenticate", 'Basic realm="github-credsproxy"')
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


def _brief_redirect(location: str) -> str:
    location = " ".join(location.split())
    return repr(location if len(location) <= 160 else location[:157] + "...")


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
    repos = ", ".join(sorted(config.allowed_repos))
    refs = ", ".join(config.protected_refs) if config.protected_refs else "(none)"
    sys.stderr.write(
        f"github-credsproxy listening on 0.0.0.0:{config.listen_port} (mode {mode}),"
        f" forwarding to {config.upstream_display}, repos: {repos},"
        f" protected push refs: {refs}\n"
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
