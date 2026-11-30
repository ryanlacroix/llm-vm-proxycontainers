# github-credsproxy

A credential-keeping git proxy for GitHub. It runs in a Docker container
outside the agent VM and holds the GitHub personal access token. The VM's git
remotes point at the proxy; the proxy forwards git's smart-HTTP protocol and
attaches the token itself, so the VM holds no GitHub credential — only a
revocable, proxy-scoped client token.

The proxy is a pure relay on one narrow surface: it forwards exactly the four
shapes of git's smart-HTTP protocol (fetch and push) for the repos named in
its allowlist, and rejects everything else — the REST API, the web UI, and all
other repos — with a 403 before the upstream is touched. Packfiles stream
through untouched in both directions, so git's own progress, retry and
credential flows see exactly what they would see talking to GitHub directly.

## Quick start

    cp .env.example .env        # then set GITHUB_PAT and GITHUB_ALLOWED_REPOS
    docker compose up --build
    curl http://127.0.0.1:8081/health      # -> ok (host port = PASSTHROUGH_PORT; 8080 is container-internal)
    docker compose logs -f                 # one log line per request

Then, inside the VM, point git at it. The published host port (8081 by
default) is distinct from ollamac-credsproxy's 8080, so both can run:

    git config --global http.followRedirects false
    git config --global credential.helper ""    # git must hold no credentials
    export GIT_TERMINAL_PROMPT=0                # add to ~/.bashrc too

    # remote URL: host gateway address, published port, canonical owner/repo.git
    git remote add origin http://publish:CLIENT_TOKEN@192.168.122.1:8081/owner/repo.git

    git ls-remote origin        # smoke test: lists refs, or fails loudly

Run `python loom.py <project-dir>` in the VM as usual, and push from the
editor's normal git flow — VS Code's Source Control shells out to this same
`git`, so commits and pushes go through the proxy without any VS Code GitHub
sign-in. Do not use VS Code's "Publish to GitHub" (it would create a repo via
api.github.com with an OAuth token stored in the VM); create repos from the
host browser instead, then add the remote as above.

## Configuration

Settings live in `.env`. `GITHUB_PAT` and `GITHUB_ALLOWED_REPOS` are required:

| Setting                 | Default              | Meaning                                                          |
|-------------------------|----------------------|------------------------------------------------------------------|
| `GITHUB_PAT`            | (required)           | attached as the password of a Basic auth on every forwarded request |
| `GITHUB_USERNAME`       | `x-access-token`     | the Basic username; GitHub's git endpoint ignores it             |
| `GITHUB_ALLOWED_REPOS`  | (required)           | comma-separated `owner/repo` entries; anything else gets 403     |
| `GITHUB_PROTECTED_REFS` | unset                | fnmatch patterns of git refs pushes may not touch (e.g. `main`); matching pushes get a local 403 before the upstream |
| `PROXY_CLIENT_TOKEN`    | unset                | when set, callers must send it (Bearer, or Basic via URL)        |
| `PROXY_UPSTREAM_TIMEOUT`| `600`                | upstream socket timeout in seconds                               |
| `MAX_BODY_BYTES`        | `1073741824`         | request-body cap (packfiles can be big); above it, 413           |
| `PASSTHROUGH_BIND`      | `127.0.0.1`          | host interface the container is published on                     |
| `PASSTHROUGH_PORT`      | `8081`               | host port the VM reaches the proxy on                            |

## Security notes

- **Repo allowlist**: only `/owner/repo.git/info/refs`, `/git-upload-pack` and
  `/git-receive-pack` under repos named in `GITHUB_ALLOWED_REPOS` are
  forwarded. A compromised VM can read and write git history of exactly those
  repos — and nothing else on github.com: no REST API, no web UI, no other
  repos, no fork/PR/issue creation.
- **Smart HTTP only**: `info/refs` must carry exactly one
  `?service=git-upload-pack` or `?service=git-receive-pack` (git's dumb HTTP
  protocol is refused). Requests are canonicalized to `owner/repo.git` before
  they leave the proxy, so the short form works from the VM without GitHub
  ever issuing a redirect.
- **Redirects are refused**: if the upstream answers 301/302/303/307/308
  anyway, the proxy converts it to a local 502 error instead of relaying it —
  following a redirect would send git straight to https://github.com around
  this proxy. The error names the Location so the remote URL can be fixed.
  Keeping `http.followRedirects false` in the VM is the second lock on this.
- **Client token** (recommended): with `PROXY_CLIENT_TOKEN` set, every inbound
  request must carry the token as `Authorization: Bearer <token>` or as Basic
  credentials — the way git sends it when the token is embedded in the remote
  URL (`http://publish:TOKEN@192.168.122.1:8081/owner/repo.git`). A missing or
  wrong token gets a GitHub-style `401` with a `WWW-Authenticate: Basic`
  challenge, so git retries with its configured credentials on its own. The
  VM's remote URLs then hold only this revocable, proxy-scoped secret, while
  the PAT stays in the container alone.
- **Token scoping on GitHub's side** (defense in depth): use a fine-grained
  personal access token scoped to exactly the allowed repos, with only
  "Contents: Read and write", and an expiration date. The proxy constrains
  what the VM can ask for; the token constrains what is possible even if the
  proxy were misconfigured. Revoking either, in the container or on GitHub,
  cuts the VM off immediately.
- **Protected push refs** (defense in depth): with `GITHUB_PROTECTED_REFS`
  set, the command list at the head of every push body is parsed before the
  upstream is contacted, and pushes that create, update or delete a matching
  ref (e.g. `refs/heads/main`) are refused with a local 403 — main can never
  be rewritten by the VM even though the attached token could in principle
  write it. A push body whose command list cannot be parsed is refused
  outright (fail closed). This is the plan-independent, layer-you-own
  companion to a GitHub branch ruleset; keep the ruleset
  (repo Settings → Rules) as the authoritative version where the plan
  supports it — the two stack, and neither hides the other's holes.
- **Bind address**: the compose default publishes on `127.0.0.1` only. For a
  NAT-ed VM, set `PASSTHROUGH_BIND=192.168.122.1` (libvirt/virt-manager) or
  `10.0.2.2` (VirtualBox/QEMU user-mode). The libvirt address exists only on
  the host's virtual bridge, so this does not expose the proxy to your LAN;
  `0.0.0.0` would (and then the client token stops being optional). Docker
  can only bind an address present at container start — if the bridge comes
  up after Docker, `docker compose restart` fixes it.
- **Header hygiene**: whatever `Authorization` the caller sends is dropped,
  never forwarded, so the VM cannot smuggle a credential through. Hop-by-hop
  headers (and `Expect`) are stripped in both directions; `Host` is rebuilt
  for the upstream. No log line ever carries a body, token or header — only
  method, path, status, bytes and duration.
- **Body cap and spooling**: request bodies are consumed before the upstream
  is contacted, spooled to memory and spilled to disk past 8 MB, so a large
  push never grows the container's RAM to meet it; bodies above
  `MAX_BODY_BYTES` are refused with 413. Chunked bodies (git's pushes past
  `http.postBuffer`) are de-chunked and re-sent with an exact Content-Length.
- The VM→proxy leg is plain HTTP across the host↔VM link only. If TLS is ever
  needed on that leg, put a TLS-terminating front in front of the published
  port.
- `GET /health` is answered locally (the container's healthcheck; allowed
  with or without a client token).

## What still reaches GitHub from elsewhere, by design

Repo creation, PRs, issues and releases are done from the host browser with
your normal GitHub session, not through this proxy: the VM never needs the
API surface, and the proxy deliberately cannot speak it.

## Layout

    proxy.py            the relay: config from the environment, one handler per
                        request (validate repo/method -> check client token ->
                        spool body -> attach Basic credential -> forward ->
                        stream back, refusing redirects)
    Dockerfile          python:3.12-alpine, standard library only, non-root
                        user, healthcheck on /health
    docker-compose.yml  the service: env_file .env, restart unless-stopped,
                        published at ${PASSTHROUGH_BIND}:${PASSTHROUGH_PORT}
    .env.example        the settings file to copy to .env (gitignored)
    test_proxy.py       the unittest suite, with a fake GitHub-shaped upstream

## Tests

Run locally (no container needed, any Python 3.10+):

    cd github-credsproxy
    python -m unittest discover -v

They pin: the token is attached as Basic and any client Authorization is
dropped; only the four smart-HTTP shapes pass, with the repo allowlist
(case-insensitive, `.git` optional) enforced before anything leaves; the
client-token gate accepts Bearer and Basic and challenges with 401;
GET /info/refs needs exactly one valid `service`; chunked and
Content-Length bodies pass through with the byte cap enforced (413), spooled
past 8 MB; protected push refs are refused before the upstream with
unparseable push bodies fail-closed; upstream 3xx becomes a local 502; the
NDJSON/packfile stream is relayed chunk by chunk (not buffered); error
statuses and bodies pass through verbatim; `/health`; config validation.
