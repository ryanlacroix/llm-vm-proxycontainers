# web-egressproxy

An egress-allowlist proxy for the agent VM's web traffic. It runs in a Docker
container outside the VM and forwards exactly the requests whose hostname is
named in its allowlist — so pip, npm, apt and every other proxy-aware tool
inside the VM can fetch dependencies, and nothing else gets past it. Unlike
the two creds proxies it injects no credentials and holds no secrets: its job
is to bound *where* the VM's web traffic can go.

It speaks the standard HTTP forward-proxy protocol its callers already use, so
no tool needs configuring beyond the proxy environment:

    CONNECT host:443 HTTP/1.1   every https:// URL. The hostname is checked
                                against the allowlist, the proxy resolves and
                                connects itself, then raw bytes are spliced in
                                both directions until either side closes or
                                the tunnel sits idle past its timeout. TLS
                                stays end-to-end: the proxy never sees inside
                                the tunnel, which is why the allowlist is
                                hostname-scoped and cannot be URL-scoped.
    GET http://host:80/...      cleartext proxy-form requests (apt and
                                friends), forwarded to port 80 only.
    GET /health                 answered locally (the container healthcheck).

Everything else is refused before the upstream is touched: other hostnames,
other ports, the VM network's gateway addresses (the two creds proxies live
there — their traffic must bypass this proxy via `no_proxy`), and so-called
origin-form requests, which mean the caller has no proxy environment set at
all. A refused CONNECT is answered with a plain-text 403 that names the
hostname, so a first run tells you exactly which hosts to add.

## Quick start

    cp .env.example .env        # then set WEB_ALLOWED_HOSTS
    docker compose up --build
    curl http://127.0.0.1:8082/health      # -> ok (host port = PASSTHROUGH_PORT; 8080 is container-internal)
    docker compose logs -f                 # one log line per request, refusals included

Then, inside the VM, point the proxy environment at it. The published host
port (8082 by default) is distinct from ollamac-credsproxy's 8080 and
github-credsproxy's 8081, so all three can run:

    export http_proxy=http://192.168.122.1:8082
    export https_proxy=http://192.168.122.1:8082
    export no_proxy=192.168.122.1,10.0.2.2,localhost     # add to ~/.bashrc too

The `no_proxy` entry matters: `no_proxy` matches by address, not port, and it
is what keeps git (port 8081) and the LLM harness (port 8080) talking to the
creds proxies directly instead of round-tripping through this one — this
proxy refuses gateway-addressed requests with a reminder if it is ever missed.

Smoke tests, one of each kind:

    pip download -d /tmp/pip-smoke babel    # positive: allowlisted, works
    curl https://example.com                # negative: 403, and the container
                                            # log names example.com as refused

Run `python loom.py <project-dir>` in the VM as usual; dependency installs
pick the proxy environment up like any other HTTP client.

## Configuration

Settings live in `.env`. `WEB_ALLOWED_HOSTS` is the only required one:

| Setting                     | Default                        | Meaning                                                        |
|-----------------------------|--------------------------------|----------------------------------------------------------------|
| `WEB_ALLOWED_HOSTS`         | (required)                     | comma-separated hostnames the VM may reach; a leading dot (`.example.com`) also matches subdomains; anything else gets 403 |
| `WEB_REFUSED_HOSTS`         | `192.168.122.1,10.0.2.2`       | hostnames refused with a "set no_proxy" hint, even if also allowlisted |
| `PROXY_CLIENT_TOKEN`        | unset                          | when set, callers must send it as `Proxy-Authorization: Bearer` or Basic; anything else gets a 407 challenge |
| `PROXY_CONNECT_TIMEOUT`     | `10`                           | seconds to open one upstream connection                        |
| `PROXY_TUNNEL_IDLE_TIMEOUT` | `600`                          | seconds a CONNECT tunnel may sit with no bytes in either direction |
| `PROXY_FORWARD_TIMEOUT`     | `600`                          | upstream socket timeout for cleartext proxy-form requests      |
| `PASSTHROUGH_BIND`          | `127.0.0.1`                    | host interface the container is published on                   |
| `PASSTHROUGH_PORT`          | `8082`                         | host port the VM reaches the proxy on                          |

Suggested allowlist starting sets (the first run completes them for you, via
the refusal log):

    pip:       pypi.org,files.pythonhosted.org
    npm:       registry.npmjs.org
    apt:       deb.debian.org,security.debian.org

Hostnames are matched case-insensitively, trailing dots and case apart: for
`CONNECT`, only port 443 is accepted; cleartext proxy-form requests go to
port 80 only.

## Security notes

- **The allowlist is hostname-scoped, not URL-scoped.** With a CONNECT tunnel
  the request inside is opaque TLS: the proxy can never see its path. A URL
  allowlist would require MITM-terminating every tunnel with the proxy's own
  CA installed inside the VM — breaking end-to-end certificate validation and
  recreating exactly the trust this setup avoids. Hostname scoping is what
  standard proxy allowlists (e.g. squid's `dstdomain`) offer, and what
  dependency fetching needs.
- **The proxy resolves, the proxy connects.** The hostname in a CONNECT is
  checked against the allowlist, but the address it stands for is whatever
  the host's own resolver says: a compromised VM cannot steer a connection at
  an IP of its choice or smuggle a disallowed host past the check by lying —
  a lying hostname just gets it a tunnel to the name's real owner.
- **It bounds where, not what.** A compromised VM can still put arbitrary
  bytes into a request to an allowlisted host (a query string, a POST body).
  That is inherent to any destination allowlist and the accepted trade for
  dependency fetching.
- **Nothing is trusted from the client for the upstream leg.** Headers other
  than hop-by-hop ones pass through, including the caller's own
  `Authorization` (some registries want it); `Proxy-Authorization` is consumed
  locally when a client token is set and never forwarded.
- **Request bodies are capped (413 above 64 MB) and read fully before the
  upstream is contacted** — a refused cleartext upload never reaches the
  origin. Chunked bodies are de-chunked and re-sent with an exact
  Content-Length. Tunnel contents are out of reach by construction; only the
  idle timeout bounds a tunnel's lifetime.
- **Redirects are relayed, then re-filtered.** Dependency managers follow
  redirects (pip's index points at a CDN domain), and every hop is a fresh
  request that comes back through this proxy to meet the allowlist again.
- **Bind address**: the compose default publishes on `127.0.0.1` only. For a
  NAT-ed VM, set `PASSTHROUGH_BIND=192.168.122.1` (libvirt/virt-manager) or
  `10.0.2.2` (VirtualBox/QEMU user-mode). The libvirt address exists only on
  the host's virtual bridge, so this does not expose the proxy to your LAN;
  `0.0.0.0` would (and then the client token stops being optional). Docker
  can only bind an address present at container start — if the bridge comes
  up after Docker, `docker compose restart` fixes it.
- **No nwfilter change is needed**: `vm-egress-filter.xml` already confines
  the VM to the gateway address, and all three proxies are published on it.
  Keep that file's discipline: nothing but the three proxy ports on that
  address.
- `GET /health` is answered locally (the container's healthcheck; allowed
  with or without a client token).

## Layout

    proxy.py            the allowlist relay: config from the environment, one
                        handler per request (CONNECT: validate -> resolve ->
                        connect -> 200 -> splice; http://: validate -> forward
                        -> stream back; everything else -> refusal)
    Dockerfile          python:3.12-alpine, standard library only, non-root
                        user, healthcheck on /health
    docker-compose.yml  the service: env_file .env, restart unless-stopped,
                        published at ${PASSTHROUGH_BIND}:${PASSTHROUGH_PORT}
    .env.example        the settings file to copy to .env (gitignored)
    test_proxy.py       the unittest suite, with fake origins and a patched
                        resolver

## Tests

Run locally (no container needed, any Python 3.10+):

    cd web-egressproxy
    python -m unittest discover -v

They pin: an allowed CONNECT is tunnelled byte-exact in both directions (by
both raw sockets and http.client's `set_tunnel`), with a refused host getting
403 and the wrong port 403 — each before any upstream contact; bytes
pipelined past the CONNECT line are still delivered; the allowlist's case-
and trailing-dot tolerance and `.domain` subdomain matching; allowed-but-
unresolvable (502) vs unconnectable (502) vs unallowlisted (403) stay
distinguishable; a tunnel streamed chunk by chunk as the origin writes; the
idle timeout closing a silent tunnel; the gateway address refused with a
`no_proxy` hint on both paths; cleartext proxy-form GET/POST to port 80 with
origin-form rewriting and Host rebuild, chunked bodies de-chunked with an
exact Content-Length, 413 before contact, `Proxy-Authorization` consumed and
never forwarded while the caller's `Authorization` is; 502/504 upstream
failures; `/health` (GET and HEAD); the `PROXY_CLIENT_TOKEN` gate on both
paths (407 without, allowed with); and `load_config` validation, including
wildcard, scheme and port-laden entries refused.
