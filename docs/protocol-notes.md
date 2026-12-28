# Protocol notes: viewer → host channel classification

What the relay treats as *read* versus *interactive* on the viewer → host path, and why
`watch-only` can be enforced at the relay at all.

Every entry states **how it was verified**. An entry marked "assumption" is a real risk: the
relay must fail closed rather than guess.

## Why this matters

`watch-only` (share policy) and the `watch-only` role must block prompt/interactive actions
without breaking the ability to *watch*. The relay does not parse tool traffic — it forwards
opaque RPC ops — so the filter works on the **op name** and, for `call`, on the **call endpoint**
(`path`). This table is the single source of truth for that classification (see
[`src/viewer/policy.ts`](../src/viewer/policy.ts#L1)).

## Viewer → host ops (the relay's own abstraction)

The viewer client talks to the relay over `POST /__share/rpc` with one of a small set of ops.
The relay reads `op` (and `id` for streams) for routing and, for `call`, the `path` for the
read/interactive decision; `body`/`payload` are forwarded verbatim
([`buildForwardedBody()`](../src/viewer/rpc.ts#L203)).

| Op | Direction | Purpose | Allowed in `watch-only`? | What blocking does |
|---|---|---|---|---|
| `stream-open` | viewer → host | Open an output stream (read session output) | **yes** | — (would break viewing) |
| `stream-next` | viewer → host | Poll the next chunk of a stream | **yes** | — (would break viewing) |
| `stream-cancel` | viewer → host | Close a stream the viewer opened | **yes** | — (would leak owner-side streams) |
| `call` → read endpoint | viewer → host | Read-only RPC: `session/list`, `session/state`, `session/page`, `session/events`, `commands/list`, page-origin `/api/present.host` and `/open-in-app/apps` | **yes** | — (would break viewing: the session list stays empty) |
| `call` → interactive endpoint | viewer → host | `session/prompt`, `session/cancel` (the session-input endpoints) | **no** | Dropped before forward; viewer gets `403 {error:{code:"liveshare/watch-only-denied", message}}` (localized `message`, code passes the carrier's `codeShaped`); the host never sees the frame |
| `asset` | viewer → host | Fetch page assets (served via `page.ts`, not this handler) | yes (separate path) | — |

Only `call`/`stream-open`/`stream-next`/`stream-cancel` reach
[`handleViewerRpc()`](../src/viewer/rpc.ts#L56); `asset` is fetched by
[`viewer/page.ts`](../src/viewer/page.ts#L1) directly.

## How this was verified

| Claim | Evidence |
|---|---|
| The relay's viewer RPC surface is exactly `call`, `stream-open`, `stream-next`, `stream-cancel` | [`SUPPORTED_OPS`](../src/viewer/rpc.ts#L35) + [`handleViewerRpc()`](../src/viewer/rpc.ts#L56) |
| Viewing (session list/state/page/events) travels over `call`, not over `stream-*` | viewer carrier `installViewerCarrier()` in `@deepseek-ai/dsh-experimental-liveshare-protocol`: every page-side connection call becomes `{op:"call", path:"/api/<namespace>/<method>", body}`, only subscriptions become `stream-open`; host side `answerCall()` in `@deepseek-ai/dsh-experimental-liveshare` derives the endpoint as `pathname.slice("/api/".length)` |
| `session/prompt` and `session/cancel` are the session-input endpoints | `VIEWER_ENDPOINT_CLASSES` in `@deepseek-ai/dsh-experimental-liveshare` (class `reader-session-input`); the viewer client calls `ctx.remoteAccess.source("session", id, "session/prompt")` |
| Dropping every `call` breaks viewing | reproduced on the live stand (relay 0.1.1 + DSH 0.3.0-rc.4): with the share in `watch-only` the viewer page listed no sessions at all, because the session list is a `call` |
| `watch-only` drops the session-input `call`, lets reads and `stream-open` through, without forwarding the dropped frame | integration tests in [`test/http-ws.test.ts`](../test/http-ws.test.ts#L1) (`watch-only 过滤` block) |
| The classification logic itself | unit tests in [`test/policy.test.ts`](../test/policy.test.ts#L1) |

## Verified on a live DSH stand (0.3.0-rc.4)

Reading **does** use `call`. Classification is therefore per endpoint, not per op:

- `call.path` is `/api/<namespace>/<method>`;
  [`callEndpointOf()`](../src/viewer/policy.ts#L77) strips the query string and the `/api/`
  prefix (`/api/session/prompt` → `session/prompt`).
- Only the session-input endpoints (`session/prompt`, `session/cancel`) are dropped in
  `watch-only`; every other `call` — the session list/state/page reads and the page-origin
  `/api/present.host` and `/open-in-app/apps` routes included — is forwarded.
- Unknown ops and `asset` stay fail-closed (not read-only).

Other viewer-reachable endpoints (`session/fork`, `session/rename`, `userQuestions/answer`,
`fileUploads/upload`, …) are **not** filtered by the relay: the host already gates them
(`fork` capability, rename only of the viewer's own child fork, `share-viewer` ACL on
owner-only endpoints), and a relay rule would have to track a growing table of DSH endpoints.
To change the blocked set, edit `INTERACTIVE_VIEWER_CALL_ENDPOINTS` in
[`src/viewer/policy.ts`](../src/viewer/policy.ts#L59).

Matching is lexical and normalised (query and extra slashes are stripped), so
`/api/session/prompt/` and `/api//session/prompt` are dropped as well — there is no spelling
the relay lets through that the host would still treat as a prompt.

Re-check on a stand (metadata only, never contents):

1. Enable `RELAY_LOG_ENABLED=true` or read the `viewer.frame.denied` audit rows (`detail` is
   `op=call path=/api/session/prompt`); confirm the denied paths are prompt/cancel only.
2. With the share in `watch-only`, the session list and output are visible, and submitting a
   prompt answers `403 {"error":{"code":"liveshare/watch-only-denied","message":"…"}}`; the viewer
   page also shows the `#liveshare-policy-notice` banner (driven by `capabilities.watchOnly` from
   `/__liveshare/context`) before any attempt.
3. If DSH adds another session-input endpoint, extend `INTERACTIVE_VIEWER_CALL_ENDPOINTS` and
   re-run the watch-only integration tests.

## Relationship to DSH `sessionMode`

DSH registers a `sessionMode` of `view` or `write`. This is **not** `watch-only`:

- `sessionMode: view` is a DSH-side tier the client uses to hide the composer. A viewer can
  still POST `call` with `/api/session/prompt` to `/__share/rpc` directly; the relay would
  forward it if not for the policy.
- `watch-only` is a relay policy that actually drops the session-input calls.

The two are independent: the relay stores its own `policy` on the share and never derives one
from the other. The stored policy is kept across re-registrations: `policy` in the registration URL
is an explicit host declaration only, and DSH sends none, so a DSH restart or a tunnel reconnect
never resets `watch-only` to `interactive`. See [`src/viewer/policy.ts`](../src/viewer/policy.ts#L1)
and the `policy` column in [`src/store/index.ts`](../src/store/index.ts#L1).
