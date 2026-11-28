# ollamac-credsproxy

A credential-keeping passthrough proxy for Ollama Cloud. It runs in a Docker
container outside the agent VM and holds the Ollama API key.

The proxy is a pure relay: method, path, query, headers and body are forwarded
as received; only the `Authorization` header is replaced. Status codes, error
bodies and the NDJSON token stream pass through untouched, so the harness's
own retry policy and streaming renderer see exactly what they would see if
they called Ollama Cloud themselves.

## Quick start

    cp .env.example .env        # then set OLLAMA_API_KEY
    docker compose up --build
    curl http://127.0.0.1:8080/health      # -> ok
    docker compose logs -f                 # one log line per request

Then, inside the VM, point the harness at it with a placeholder key:

    # <harness>/config/ollama_config.json
    {
      "api_key": "unused",                  # load_ollama_config requires an entry; the proxy discards it
      "base_url": "http://10.0.2.2:8080",   # the VM's host-side address, e.g. VirtualBox NAT's 10.0.2.2
      "model": "glm-5.3-flash",
      "models": ["glm-5.3", "glm-5.3-flash", "minimax-m3"]
    }

Run `python loom.py <project-dir>` in the VM as usual.

## Configuration

Settings live in `.env`. Only the key is required:

| Setting                   | Default                    | Meaning                                                    |
|---------------------------|----------------------------|------------------------------------------------------------|
| `OLLAMA_API_KEY`          | (required)                 | attached as `Bearer` to every forwarded request            |
| `OLLAMA_UPSTREAM_URL`     | `https://ollama.com`       | bare base URL; the harness appends `/api/chat` itself      |
| `PROXY_ALLOWED_PATHS`     | `/api/chat,/v1/messages`   | comma-separated allowlist; anything else returns 403       |
| `PROXY_CLIENT_TOKEN`      | unset                      | when set, callers must send `Authorization: Bearer <it>`   |
| `PROXY_UPSTREAM_TIMEOUT`  | `600`                      | upstream socket timeout in seconds                         |
| `PASSTHROUGH_BIND`        | `127.0.0.1`                | host interface the container is published on               |
| `PASSTHROUGH_PORT`        | `8080`                     | host port the VM reaches the proxy on                      |

## Security notes

- **Allowlist**: only `/api/chat` and `/v1/messages` are forwarded by default,
  so a compromised VM can spend the key on inference, and nothing else Ollama
  Cloud serves.
- **Client token** (recommended whenever the proxy is reachable beyond the
  host loopback): with `PROXY_CLIENT_TOKEN` set, every inbound request must
  carry `Authorization: Bearer <token>`, checked with a constant-time
  comparison. The VM's config can then hold that token in its `api_key`
  field — a revocable, proxy-scoped secret that is worthless outside this
  proxy — while the upstream key stays in the container alone.
- **Bind address**: the compose default publishes on `127.0.0.1` only, which
  is still reachable from a NAT-ed VM through the host-side gateway address
  (e.g. VirtualBox's `10.0.2.2`). If the VM reaches the host over a LAN IP
  (bridged networking), set `PASSTHROUGH_BIND=0.0.0.0` and set a client token.
- **Header hygiene**: whatever `Authorization` the caller sends is dropped,
  never forwarded, so the VM cannot smuggle credentials through. Hop-by-hop
  headers are stripped in both directions; `Host` is rebuilt for the upstream.
- **No logging of secrets**: the log lines carry method, path, status, bytes
  and duration only — never bodies, tokens or headers.
- The VM→proxy leg is plain HTTP; it crosses only the host↔VM link. If that
  link cannot be trusted and TLS is needed, put a TLS-terminating front
  (e.g. a reverse proxy with certificates) in front of the published port.
- Request bodies above 64 MB are refused (413) before the upstream is touched;
  `GET /health` is answered locally (used by the container's healthcheck and
  always allowed, with or without a client token).

## Layout

    proxy.py            the relay: config from the environment, one handler per
                        request (validate -> attach key -> forward -> stream back)
    Dockerfile          python:3.12-alpine, standard library only, non-root user,
                        healthcheck on /health
    docker-compose.yml  the service: env_file .env, restart unless-stopped,
                        published at ${PASSTHROUGH_BIND}:${PASSTHROUGH_PORT}
    .env.example        the settings file to copy to .env (gitignored)
    test_proxy.py       the unittest suite, with a fake Ollama-shaped upstream

## Tests

Run locally (no container needed, any Python 3.10+):

    cd ollamac-credsproxy
    python -m unittest discover -v

They pin: the key is attached and any client Authorization is dropped; method,
path, query, headers and body pass through unchanged; the NDJSON stream is
relayed chunk by chunk (not buffered); error statuses and bodies pass through
verbatim; the allowlist, the 64 MB body cap, 502/504 handling and `/health`;
the client-token gate; config validation.
