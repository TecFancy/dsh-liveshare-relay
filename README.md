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
- Per-share `watch-only` policy: the relay drops the session-input viewer → host `call`s
  (`session/prompt`, `session/cancel`; they never reach the host) and answers
  `403 {"error":{"code":"liveshare/watch-only-denied","message":"…"}}` with a localized,
  human-readable `message`; stream reads and the session reads that also travel over `call` keep
  working.
- Viewer-facing policy feedback: the viewer page gets a top-center notice banner (driven by the
  additive `capabilities.policy` / `capabilities.watchOnly` fields of `/__liveshare/context`), the
  share directory badges `watch-only` shares, and the refusal above explains itself instead of
  `Relay answered HTTP 403`.
- Full rc.5 viewer contract, including `GET /__liveshare/context` (page state: mode, reason, owner
  identity, online flag) and viewer sign-in entry `GET /__liveshare/auth/start`.
- Viewer share directory at `/` (the target of DSH's "back to share list" and brand links).
- Bounded resources: asset cache (64 MB), per-viewer/per-share stream limits with LRU eviction,
  request body and WebSocket payload caps, login rate limiting, stream idle TTL below the owner's.
- SQLite storage (Node's built-in `node:sqlite`); credentials and sessions are stored hashed only.
- User directory in SQLite with roles `owner`, `viewer`, `watch-only`, `banned`, `admin`; YAML is
  imported once and can be exported again.
- Admin REST API guarded by a separate `RELAY_ADMIN_TOKEN` (loopback-only by default); every
  admin action is audited.
- Optional structured logging, disabled by default, with secret redaction.
- Pluggable authentication: `local-password` today, with a documented provider contract reserved
  for OIDC/Keycloak, WebAuthn, magic-link and mTLS.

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
| `RELAY_DENIED_FRAME_MAX_ATTEMPTS` | no | `60` | Watch-only refusals per viewer per window before `429` |
| `RELAY_DENIED_FRAME_WINDOW_MS` | no | `60000` | Window for the watch-only refusal limit |
| `RELAY_ASSET_CACHE_MAX_BYTES` | no | `67108864` | Asset cache budget (0 disables) |
| `RELAY_ASSET_CACHE_ENTRY_MAX_BYTES` | no | `2097152` | Largest cached asset |
| `RELAY_MAX_REQUEST_BODY_BYTES` | no | `4194304` | HTTP request body cap |
| `RELAY_MAX_WS_PAYLOAD_BYTES` | no | `33554432` | Owner WebSocket frame cap (plugin bundle frames can exceed 32 MB) |
| `RELAY_OWNER_CREDENTIAL_TTL_MS` | no | `604800000` | Owner credential lifetime (7 days) |
| `RELAY_OWNER_AUTH_CODE_TTL_MS` | no | `60000` | Authorization code lifetime |
| `RELAY_SESSION_TTL_MS` | no | `43200000` | Login session lifetime (12 hours) |
| `RELAY_LOGIN_MAX_ATTEMPTS` | no | `10` | Failed logins per IP per window |
| `RELAY_LOGIN_WINDOW_MS` | no | `900000` | Login rate-limit window |
| `RELAY_ADMIN_TOKEN` | no | — | Enables the admin API. Empty disables it (404). |
| `RELAY_ADMIN_LOCALHOST_ONLY` | no | `true` | Restrict the admin API to loopback addresses (`127.0.0.0/8`, `::1`). With `RELAY_TRUST_PROXY` the client from `X-Forwarded-For` must be loopback too, so proxied requests need `false` (or an SSH tunnel). |
| `RELAY_LOG_ENABLED` | no | `false` | Enable structured logging. |
| `RELAY_LOG_LEVEL` | no | `info` | `error` / `warn` / `info` / `debug` / `trace`. |
| `RELAY_LOG_FORMAT` | no | `json` | `json` or `text`. |
| `RELAY_LOG_DEST` | no | `stderr` | `stdout`, `stderr`, or a file path. |
| `RELAY_LOG_INCLUDE_META` | no | `true` | Include request context (ip, userId, shareId). |
| `RELAY_AUTH_PROVIDERS` | no | `local-password` | Enabled auth provider ids. |

## User store and roles

Users live in SQLite (`users` / `user_roles` tables). `users.yaml` is an import/export format: on
first start, if the user table is empty and `RELAY_USERS_FILE` exists, it is imported once. After
that, manage users with the CLI or the admin API. Regenerating the file does not overwrite users.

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
not authenticate.

Roles:

| Role | Meaning |
|---|---|
| `owner` | May authorize a DSH host and publish shares. |
| `viewer` | May sign in to read and interact with shared sessions. |
| `watch-only` | May sign in, but the relay drops the session-input calls for this user on any share (read-only). |
| `banned` | Authentication is refused outright. |
| `admin` | Reserved administrator marker. It does **not** authenticate the admin API — the sole admin credential is `RELAY_ADMIN_TOKEN`. It only marks the account, and it counts for the last-admin guard below. |

One account may hold several roles (an owner usually also reads its own shares). Startup only needs
at least one user; the `owner` role is checked at login time.

A user entry may also carry `disabled: true`. A disabled account signs in nowhere and keeps no
capabilities: `user disable` deletes its web sessions in the same transaction, and the capability
lookup treats a disabled account as banned, so a stale cookie cannot view or interact even if it
were somehow still around. `user export` writes `disabled: true` for such users and `user import`
honours it. Exported scalars are written as plain values when safe and as JSON strings otherwise, so
a `displayName` with spaces round-trips. First-start import is a single transaction: either the whole
`users.yaml` lands or nothing does, and the next start retries.

### Share policy: interactive vs watch-only

A share carries a `policy` of `interactive` (default) or `watch-only`. A host may declare it with the
`policy` registration query parameter; DSH never sends one (`registration-url.ts`), and the host has
no policy concept of its own. An **absent** parameter therefore means *keep*: a re-registration — a
DSH restart or a tunnel reconnect — leaves the stored policy untouched, and a brand-new share starts
as `interactive`. A policy a host does declare is applied, and when it differs from the stored one it
is audited as `share.policy.changed` with `detail: policy=<value> via=register`.

In `watch-only`, the relay drops the viewer → host session-input `call`s — endpoints
`session/prompt` and `session/cancel` — **before forwarding**: the host never receives them, and
the viewer gets `403 {"error":{"code":"liveshare/watch-only-denied","message":"…"}}`. The `message`
is localized from `Accept-Language` (`ru` / `en` / `zh`) and phrased in user terms ("this
session's access policy is “View only”: the message was not sent"); the `code` matches the
carrier's `codeShaped`, so the DSH client renders that message instead of
`Relay answered HTTP 403 (liveshare/relay-error)`. Stream reads
(`stream-open` / `stream-next` / `stream-cancel`), page assets and the read-only `call`s
(`/api/session/list`, `/api/session/state`, `/api/session/page`, …) keep working, so the viewer
still lists sessions and sees output and state. The effective mode is
`watch-only` when the share policy is `watch-only` **or** the user lacks `canInteract`
(roles `watch-only` / `banned`).

This is **not** DSH's `sessionMode: view`: `view` only hides the composer client-side, while
`watch-only` is enforced at the relay. See [docs/protocol-notes.md](docs/protocol-notes.md) for the
channel classification.

Change the policy without a restart via the CLI (the admin fallback; the policy is relay state and
survives re-registrations):

```sh
dsh-liveshare-relay share set-policy <shareId> watch-only|interactive
```

Refused frames are audited (`viewer.frame.denied`; op and, for `call`, the normalized
endpoint `/api/<endpoint>` — no query, fragment or body contents, and the detail is truncated —
plus type/user/share) and rate limited per viewer
(`RELAY_DENIED_FRAME_MAX_ATTEMPTS` / `RELAY_DENIED_FRAME_WINDOW_MS`).

### What the viewer sees under `watch-only`

DSH does not know about the relay policy, so the relay surfaces it on its own surfaces:

- `GET /__liveshare/context` carries two additive capability fields: `policy` (`interactive` /
  `watch-only`) and `watchOnly` (effective: the share policy is `watch-only` **or** the user lacks
  `canInteract`). The rc.5 client ignores unknown fields; the relay's own notice script reads them.
- The relay injects a small notice script into the viewer page as the second `<script>` in
  `<head>`, right after the carrier. While `watchOnly` is true it renders a fixed top-center banner
  `#liveshare-policy-notice` below DSH's own status banner (`#liveshare-viewer-status`) when that
  one is visible: “This session's access policy is “View only”…”, «Действует политика доступа к
  сеансу «Только просмотр»…», 当前会话的访问策略为「仅限查看」… (the language follows the page's
  `<html lang>`). It re-reads the context on `focus` / `visibilitychange`, so flipping the policy
  back to `interactive` removes the banner without a reload. Its colors use the same DSH platform
  tokens as DSH's own banner (`--dsw-alias-bg-layer-2` / `--dsw-alias-label-primary` /
  `--dsw-alias-border-l2`, with `Canvas` / `CanvasText` system-color fallbacks), so it stays
  readable in the light and dark DSH themes and recolors on a theme switch without a reload. The
  composer itself is **not** disabled: DSH's `ctx.conversation.blocks` registry has one slot per
  session and DSH's own viewer plugin overwrites it on every publish.
- A viewer who sends anyway gets the localized refusal message described above.
- `GET /` badges `watch-only` shares (`Только просмотр` / `View only` / `仅限查看`, chosen from
  `Accept-Language`, falling back to Chinese) with a tooltip explaining the effect.

### Owner policy API (owner-authenticated)

A DSH-side plugin can read and change a share's policy without the admin token, authenticating with
the same owner credential the host already holds. The endpoint lives next to the other owner routes
and checks that the caller owns the share.

| Method | Path | Body | Purpose |
|---|---|---|---|
| `GET` | `/__liveshare/share/policy?shareId=…` | — | Read the policy (`{shareId, policy, accessVersion}`) |
| `PUT` | `/__liveshare/share/policy?shareId=…` | `{policy}` | Set the policy (`watch-only` / `interactive`) |

Both require the `x-liveshare-owner-credential` header. A missing/expired/revoked credential is
`401`, a share owned by another owner is `403`, an unknown share is `404`, an unknown policy value
is `400`, and any other HTTP method is `405`. `410` (`share-stopped` / `share-expired`) is returned
by `PUT` only, and ownership is checked before the share state, so a foreign owner never learns
whether someone else's share is stopped. `GET` returns the stored policy of any existing own share,
including a stopped or expired one. Every change is audited as `share.policy.changed` with the owner
as the actor. No static management token is used or required.

The flat ACL snapshot returned by `GET /__liveshare/requests` also carries the current `policy`
(additive), so a host can read it through the route it already uses.

### User CLI

```sh
dsh-liveshare-relay user add <id> [--password <p>] [--display-name <n>] [--role <role>...]
dsh-liveshare-relay user remove <id>
dsh-liveshare-relay user list
dsh-liveshare-relay user reset-password <id> [--password <p>]
dsh-liveshare-relay user set-role <id> --role <role> [--remove]
dsh-liveshare-relay user disable <id>
dsh-liveshare-relay user enable <id>
dsh-liveshare-relay user import <path>
dsh-liveshare-relay user export <path>
dsh-liveshare-relay share set-policy <shareId> watch-only|interactive
dsh-liveshare-relay share show-policy <shareId>
```

When `--password` is omitted, a random password is generated and printed. The CLI refuses to remove,
disable, ban or demote the last account that can still authorize a host (`owner`) or administer the
relay (`admin`). Holders are counted by capability among **active** accounts: a disabled or banned
account does not count, so the only working owner cannot be disabled, banned or deleted even if other
owner rows exist.

### Admin API

The admin API is disabled while `RELAY_ADMIN_TOKEN` is empty. When set, it is reachable at
`/__liveshare/admin/*` and authenticated with `Authorization: Bearer <token>` or
`X-Relay-Admin-Token`. **That token is the only credential**: no role in the user store — `admin`
included — authenticates the admin API, and an owner or viewer session cookie is not accepted here.
With `RELAY_ADMIN_LOCALHOST_ONLY=true` (the default) the request must come from loopback; when
`RELAY_TRUST_PROXY=true` the client named in `X-Forwarded-For` must be loopback as well, so a reverse
proxy running on the same machine does not widen the boundary. Every action is written to the audit
log, whose `detail` is also capped at 256 UTF-8 bytes in the store: a client-supplied string can
never bloat an audit row (rows are kept for the retention period).

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/__liveshare/admin/users` | List users |
| `POST` | `/__liveshare/admin/users` | Create a user |
| `GET` | `/__liveshare/admin/users/:id` | Read one user |
| `PATCH` | `/__liveshare/admin/users/:id` | Update `displayName` / `disabled` |
| `DELETE` | `/__liveshare/admin/users/:id` | Delete a user |
| `POST` | `/__liveshare/admin/users/:id/password` | Reset the password |
| `PUT` | `/__liveshare/admin/users/:id/roles` | Replace the role set |
| `PUT` | `/__liveshare/admin/shares/:id/policy` | Set a share policy (`{policy}`) |
| `GET` | `/__liveshare/admin/audit` | Recent audit events |
| `GET` | `/__liveshare/admin/health` | Liveness probe |

### Logging

Logging is off by default. Enable it with `RELAY_LOG_ENABLED=true` and tune `RELAY_LOG_LEVEL`,
`RELAY_LOG_FORMAT`, `RELAY_LOG_DEST`, `RELAY_LOG_INCLUDE_META`. Secrets (passwords, tokens,
credentials, cookies, the admin token) are redacted before output; frame contents are never logged,
only metadata. A log destination that cannot be written (missing directory, read-only file system,
disk full) is reported once on stderr and then skipped — the relay keeps serving instead of dying
because of its own log file.

### Authentication providers

The current password + scrypt path is one provider (`local-password`) behind a registry. Set
`RELAY_AUTH_PROVIDERS` to a comma-separated list of provider ids; `local-password` is always
available. Reserved ids for future providers — `oidc`, `webauthn`, `magic-link`, `mtls` — are
registered as stubs and report `provider-unavailable` until implemented. The provider contract is
documented in `src/auth/providers/types.ts`.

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
in memory, at most 64 per owner: the client picks `state`, so without the per-owner cap a
single signed-in account could fill the whole pool and make `beginPoll` refuse everyone
else (`409 Authorization unavailable`). Restarting the process requires a new sign-in for
unfinished attempts.
Polling is bounded twice: 10 polls per second per attempt and 10 polls per second per owner across
all of that owner's attempts (extra polls answer `503 {error:"retry-later"}` without invalidating the
attempt), so opening more login forms does not multiply the load one client can cause.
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
  immediately on the next call. The capability check (`canView`, `canInteract`) is repeated on every
  request, so disabling, banning or deleting an account cuts off its live sessions at once, and the
  watch-only decision is re-taken *after* the request body has been read — together with the viewer
  session and `canView` — so a policy flip from the CLI or the admin API, or a ban that lands while
  the body is still on the wire, is honoured before the frame is forwarded.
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
  identity — never the owner's name, the allowlist, or the online flag. For readers who may view it
  also carries the additive `capabilities.policy` / `capabilities.watchOnly` fields that feed the
  relay's own policy notice (see “What the viewer sees under `watch-only`”); DSH ignores them.
- Relay `watch-only` is enforced server-side and is independent of the page's DSH `sessionMode`: a
  `view` tier only hides the composer, it does not stop a crafted `call` to `/api/session/prompt`
  from reaching the host. Only the relay policy (and the `watch-only` role) drop it. The relay
  classifies `call` by endpoint, so narrowing a share to `watch-only` does not hide the session
  list or output from the viewer.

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
ones still unverified. See [docs/protocol-notes.md](docs/protocol-notes.md) for the viewer → host
channel classification that backs the `watch-only` filter.

## Compatibility

- LiveShare wire protocol version **1**.
- Developed and verified against DSH `0.2.2-rc.5` (viewer client and owner host).
- The relay needs no code from DSH itself; keep the protocol dependency reasonably close to the
  owner's version and rebuild when DSH changes the LiveShare contract.

## License

MIT
