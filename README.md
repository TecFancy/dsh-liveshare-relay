# dsh-liveshare-relay

Self-hosted relay for **DeepSeek Harness LiveShare** sessions: share one DSH Session through a
relay you control, with real owner authentication, per-share ACL, and opaque forwarding.

DSH ships the owner half of LiveShare (`@deepseek-ai/dsh-experimental-liveshare`) but not the relay
that carries viewer traffic to it. This is that relay — a plain Node service, no Cordis, no plugin
runtime.

## Why this exists

The other public relay implementation (`dsh-crossdesk-relay`) leaves `/__liveshare/owner-authorize`
unauthenticated: three anonymous requests are enough to obtain an owner credential, and the identity
inside it can be chosen freely. PKCE does not help there because the attacker picks both the
challenge and the verifier.

This relay requires a real owner login before any credential is issued, signs and hashes every
owner credential, and binds every share to the owner that claimed it. Viewers sign in too; there is
no anonymous viewer path.

## Features

- Owner login (password, scrypt) + PKCE authorization; short-lived single-use codes.
- Viewer login with a separate cookie name and session scope on the same origin; every request
  re-checks the share ACL.
- `open` (any signed-in viewer) and `selected` (allowlist) share modes, `view` / `write` tiers,
  fork switch, share expiry.
- Opaque forwarding of `call` / `stream-*` frames and page assets; the relay never parses tool
  traffic and never forwards viewer-supplied identity.
- Full rc.5 viewer contract, including `GET /__liveshare/context` (page state: mode, reason, owner
  identity, online flag) and viewer sign-in entry `GET /__liveshare/auth/start`.
- Viewer share directory at `/` (the target of DSH's "back to share list" and brand links).
- Bounded resources: asset cache (64 MB), per-viewer/per-share stream limits with LRU eviction,
  request body and WebSocket payload caps, login rate limiting, stream idle TTL below the owner's.
- SQLite storage (Node's built-in `node:sqlite`); credentials and sessions are stored hashed only.

## Requirements

- Node.js **>= 24** (uses the built-in `node:sqlite`)
- A `users.yaml` with at least one user; an account needs the `owner` role to authorize a DSH host
- A TLS reverse proxy in front (Caddy/nginx) — the default bind is loopback and the relay speaks
  plain HTTP, so a non-loopback `RELAY_HOST` publishes it without TLS

## Install

```sh
npm install -g dsh-liveshare-relay
dsh-liveshare-relay --version
```

Or run it without installing:

```sh
npx dsh-liveshare-relay --help
```

## Quick start

```sh
# 1. signing secret (base64url, >= 32 bytes)
export RELAY_SIGNING_SECRET="$(node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))")"

# 2. users.yaml (the hash must be the real output, not the placeholder)
mkdir -p ./data
HASH="$(dsh-liveshare-relay hash-password 'owner-password')"
cat > ./data/users.yaml <<YAML
users:
  alice:
    subjectId: alice
    displayName: Alice
    password: "$HASH"
    roles:
      - owner
      - viewer
YAML

# 3. run
RELAY_PUBLIC_URL=https://relay.example.com dsh-liveshare-relay

# 4. check
curl -s http://127.0.0.1:8787/__liveshare/health
```

Then in the DSH share dialog enter `https://relay.example.com` once. DSH stores that relay address
and produces links of the form `https://relay.example.com/?shareId=...`.

## Configuration

All configuration is environment variables. Required values are validated at startup and the relay
refuses to start when one is missing or invalid.

Optional values are not guessed: if `RELAY_PUBLIC_URL` is empty (or not `https://`) the session
cookies are issued without the `Secure` flag, which only matters if the relay is reached over plain
HTTP.

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `RELAY_SIGNING_SECRET` | yes | — | base64url, >= 32 bytes. Signs owner credentials. Sessions are random tokens stored as SHA-256 hashes, so rotating this does not invalidate them. |
| `RELAY_USERS_FILE` | no | `./data/users.yaml` | User directory |
| `RELAY_DATABASE_PATH` | no | `./data/relay.db` | SQLite database file |
| `RELAY_HOST` | no | `127.0.0.1` | Listen address |
| `RELAY_PORT` | no | `8787` | Listen port |
| `RELAY_PUBLIC_URL` | no | — | Public base URL; decides the `Secure` cookie flag. The relay does not build share links, DSH does. |
| `RELAY_TRUST_PROXY` | no | `false` | Trust `X-Forwarded-For` / `X-Forwarded-Proto` |
| `RELAY_RELEASE_ID` | no | package version | Reported by `/health` and `/__liveshare/health` as `release_id` |
| `RELAY_STREAM_IDLE_TTL_MS` | no | `90000` | Must be < 120000 (the owner's own TTL) |
| `RELAY_MAX_STREAMS_PER_VIEWER` | no | `64` | Tracked streams per viewer (LRU eviction, then hard limit) |
| `RELAY_MAX_STREAMS_PER_SHARE` | no | `256` | Hard per-share stream ceiling |
| `RELAY_ASSET_CACHE_MAX_BYTES` | no | `67108864` | Asset cache budget (0 disables) |
| `RELAY_ASSET_CACHE_ENTRY_MAX_BYTES` | no | `2097152` | Largest cached asset |
| `RELAY_MAX_REQUEST_BODY_BYTES` | no | `4194304` | HTTP request body cap |
| `RELAY_MAX_WS_PAYLOAD_BYTES` | no | `33554432` | Owner WebSocket frame cap (plugin bundle frames can exceed 32 MB) |
| `RELAY_OWNER_CREDENTIAL_TTL_MS` | no | `604800000` | Owner credential lifetime (7 days) |
| `RELAY_OWNER_AUTH_CODE_TTL_MS` | no | `60000` | Authorization code lifetime |
| `RELAY_SESSION_TTL_MS` | no | `43200000` | Login session lifetime (12 hours) |
| `RELAY_LOGIN_MAX_ATTEMPTS` | no | `10` | Failed logins per IP per window |
| `RELAY_LOGIN_WINDOW_MS` | no | `900000` | Login rate-limit window |

## users.yaml

```yaml
users:
  alice:
    subjectId: alice
    displayName: Alice
    password: scrypt$<salt>$<hash>
    roles:
      - owner
      - viewer
```

Generate the hash with `dsh-liveshare-relay hash-password 'your-password'` and paste the whole
output into `password:` — the file above is a format sketch, the literal `scrypt$<salt>$<hash>` will
not authenticate. `owner` may authorize a DSH host and publish shares; `viewer` may sign in to read
them. One account can hold both. Startup only needs at least one user; the `owner` role is checked
at login time.

## How it works

```
DSH host (owner)                 relay                         viewer browser
   |                              |                                 |
   |-- owner login + PKCE ------> |                                 |
   |<- signed credential -------- |                                 |
   |== WebSocket registration ==> |  (shareId + gateway token)      |
   |                              | <--- share link, sign in ------ |
   |                              | --- /__liveshare/context -----> |  page state
   | <---- opaque call/stream --- | <--- /__share/rpc ------------- |
   | --- assets (index, JS) ----> | --- viewer page --------------> |
```

The relay serves the viewer page by fetching the owner's index document over the tunnel and
injecting the protocol carrier script; all subsequent page assets and API calls are forwarded
opaquely. Share state (ACL, stopped, expiry) lives in the relay's SQLite database.

### Owner login polling

DSH 0.3.0-rc.4 requests `mode=poll` on `/__liveshare/owner-authorize`. After owner
sign-in the relay holds the request for five minutes. Confirm only requests you started
yourself. The host posts `{state, instanceKey}` to `/__liveshare/owner-login-poll`
and receives `expired` (including before sign-in), `pending`, or `issued` with a code.
The host exchanges the code at `/__liveshare/owner-credential` using PKCE. Older
clients without `mode=poll` still receive the code through the browser opener.

Route browser and host requests to the same relay process. Up to 1024 attempts live
in memory. Restarting the process requires a new sign-in for unfinished attempts.
Issued codes use the configured authorization code lifetime. Avoid logging authorization
query strings and poll responses.

## Deployment

See [deploy/README.md](deploy/README.md) for a systemd + Caddy walkthrough, and
[deploy/relay.env.example](deploy/relay.env.example) for a commented environment file.

Behind a reverse proxy set `RELAY_TRUST_PROXY=true`, `RELAY_PUBLIC_URL=https://...`, and make sure
WebSocket upgrades are forwarded (Caddy does this by default).

## Security model

- **No anonymous credentials.** `/__liveshare/owner-authorize` requires an owner session and CSRF;
  codes are single-use and PKCE (S256) bound.
- **Credentials are signed and hashed.** The DSH owner can decode the payload for display, while the
  relay stores only a SHA-256 hash. The store has a revoke operation and a revoked-at column, but
  `0.1.x` exposes no endpoint or CLI to invoke it, so revocation is currently a schema capability
  rather than a feature.
- **Viewer identity is asserted by the relay**, never taken from the request body; share ownership
  is checked on WebSocket registration, so one owner cannot hijack another's share id.
- **Viewer reads are re-authorized per request**; stopping a share or revoking a viewer takes effect
  immediately on the next call.
- **Bounded resources** keep a hostile viewer from growing the relay's memory or owning unlimited
  owner-side streams.
- The relay is not a general-purpose proxy: only page assets (`index.html`, `assets/`, `plugins/`,
  three top-level icons), viewer RPC frames, and owner protocol endpoints are served. Source maps
  are never forwarded.

## Viewer experience notes

The viewer page is the owner's DSH web client (that is what LiveShare forwards), so it looks like
DSH. Two relay-owned surfaces help navigation:

- `GET /` (no `shareId`) is a relay-rendered directory of the signed-in account's own active
  shares. DSH's "back to share list" and brand links target it.
- `GET /__liveshare/context` tells the page its state. Stopped/expired/denied shares are reported as
  `200` with `capabilities.sessionModeReason` because the rc.5 client only maps `404`/`401` statuses
  itself; denied responses are redacted to the reason, the share's access tier, and the reader's own
  identity — never the owner's name, the allowlist, or the online flag.

Plugin panels that call owner-only host routes (for example a third-party subscription manager that
registers raw `/api/...` fetch routes) cannot be authorized by LiveShare; the owner refuses them and
the viewer sees a one-time "plugin not available in this share" notice. Only Typert Remote methods
can be exposed to viewers, and only when the share enables plugin access.

## Development

These commands need a checkout: the published package ships `lib/`, `bin/`, `deploy/` and the docs,
but not `src/`, `test/` or the `tsconfig` files.

```sh
npm install
npm run type-check
npm test
npm run build
```

`npm test` runs the unit suite; the browser popup test lives in `test/browser-popup.e2e.ts` and is
run separately.

The relay deliberately does not import Cordis or run inside a Cordis composition. The protocol
package (`@deepseek-ai/dsh-experimental-liveshare-protocol`) is used only for frame codecs, identity
helpers, and the viewer carrier script, which are plain functions.

See [docs/protocol-gaps.md](docs/protocol-gaps.md) for the wire facts this relay relies on and the
ones still unverified.

## Compatibility

- LiveShare wire protocol version **1**.
- Developed and verified against DSH `0.2.2-rc.5` (viewer client and owner host).
- The relay needs no code from DSH itself; keep the protocol dependency reasonably close to the
  owner's version and rebuild when DSH changes the LiveShare contract.

## License

MIT
