# dsh-liveshare-relay

Self-hosted relay for DeepSeek Harness LiveShare sessions.

DSH ships the **owner half** of LiveShare (`@deepseek-ai/dsh-experimental-liveshare`) but not the
relay that carries viewer traffic to it. This is that relay.

## Why this exists

The only other relay implementation (`dsh-crossdesk-relay`) has a critical flaw: its
`/__liveshare/owner-authorize` endpoint has no authentication at all. Three anonymous requests are
enough to obtain a 30-day owner credential, and the identity in it can be chosen freely. PKCE does
not help there because the attacker picks both the challenge and the verifier.

This relay requires a real owner login before any credential is issued, and every share is bound to
the owner that claimed it.

## Status

**P1 complete.** Storage, authentication, and session layers are implemented and tested (76 tests).
Protocol endpoints and the viewer page are not implemented yet.

## Requirements

- Node.js >= 24 (uses the built-in `node:sqlite`)
- A `users.yaml` file with at least one `owner` role

## Configuration

All configuration is environment variables. The relay refuses to start when a required value is
missing or invalid — it never falls back to an insecure default.

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `RELAY_SIGNING_SECRET` | **yes** | — | base64url, >= 32 bytes. Signs owner credentials. |
| `RELAY_USERS_FILE` | yes | `./data/users.yaml` | User directory |
| `RELAY_DATABASE_PATH` | no | `./data/relay.db` | SQLite file |
| `RELAY_HOST` | no | `127.0.0.1` | Listen address |
| `RELAY_PORT` | no | `8787` | Listen port |
| `RELAY_PUBLIC_URL` | no | — | Public base URL, used for share links and cookie `Secure` |
| `RELAY_TRUST_PROXY` | no | `false` | Trust `X-Forwarded-For` / `X-Forwarded-Proto` |
| `RELAY_STREAM_IDLE_TTL_MS` | no | `90000` | Must be < 120000 (the owner's own TTL) |

Generate a signing secret:

```sh
node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))"
```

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

Generate a password hash:

```sh
node -e "import('./lib/auth/users.js').then(m => m.hashPassword(process.argv[1]).then(console.log))" 'your-password'
```

## Viewer directory

`GET /` without a `shareId` serves a small directory of the signed-in account's own active
shares. DSH's viewer chrome links here from its brand and from the "back to the share list"
action, so the relay answers it instead of a dead end. Only shares owned by the requesting account are listed; stopped and expired shares,
and DSH's probe shares (whose title is the session id), are filtered out.

Owner registrations persist the owner display name and DSH version on the share row (schema v2),
so a viewer page still shows who shared it while the owner is offline.

## Development

```sh
npm install
npm run type-check
npm test
npm run build
```

## Dependency boundary

The relay does **not** import Cordis and does not run inside a Cordis composition. It is a plain
Node HTTP/WebSocket service.

`@deepseek-ai/cordis` does appear in `node_modules` as a **transitive peer** of
`@deepseek-ai/dsh-experimental-liveshare-protocol` (which declares it as a peer for its own consumers).
Nothing in `src/` imports it, and the relay never loads a Cordis plugin. The protocol package is used
only for its frame codecs and identity helpers, which are plain functions.

This distinction matters for the "no Cordis dependency" acceptance criterion: the criterion is about
**runtime coupling**, not about whether the package happens to sit in the install tree.

## Design notes

- **Owner credentials are signed *and* hashed.** The signature lets the DSH owner decode the payload
  for display; the hash lets the relay revoke a credential. Neither replaces the other.
- **Auth codes are consumed atomically** in a `BEGIN IMMEDIATE` transaction, so a code can be
  redeemed exactly once.
- **Owner and viewer sessions are separate domains** with different cookie names and scopes.
- **The stream idle TTL is capped below the owner's 120 s** so the relay never believes a stream is
  alive after the owner has reclaimed it.
