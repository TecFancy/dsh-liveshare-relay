# Protocol notes: viewer → host channel classification

What the relay treats as *read* versus *interactive* on the viewer → host path, and why
`watch-only` can be enforced at the relay at all.

Every entry states **how it was verified**. An entry marked "assumption" is a real risk: the
relay must fail closed rather than guess.

## Why this matters

`watch-only` (share policy) and the `watch-only` role must block prompt/tool actions without
breaking the ability to *watch*. The relay does not parse tool traffic — it forwards opaque
RPC ops — so the filter works on the **op name**, not on wire frames. This table is the single
source of truth for that classification (see [`src/viewer/policy.ts`](../src/viewer/policy.ts:1)).

## Viewer → host ops (the relay's own abstraction)

The viewer client talks to the relay over `POST /__share/rpc` with one of a small set of ops.
The relay only reads `op` (and `id` for streams); `body`/`payload`/`path` are forwarded verbatim
([`buildForwardedBody()`](../src/viewer/rpc.ts:151)).

| Op | Direction | Purpose | Allowed in `watch-only`? | What blocking does |
|---|---|---|---|---|
| `stream-open` | viewer → host | Open an output stream (read session output) | **yes** | — (would break viewing) |
| `stream-next` | viewer → host | Poll the next chunk of a stream | **yes** | — (would break viewing) |
| `stream-cancel` | viewer → host | Close a stream the viewer opened | **yes** | — (would leak owner-side streams) |
| `call` | viewer → host | Invoke an RPC (submit prompt, run tools, other writes) | **no** | Dropped before forward; viewer gets `403 {error:"watch_only_denied"}`; the host never sees the frame |
| `asset` | viewer → host | Fetch page assets (served via `page.ts`, not this handler) | yes (separate path) | — |

Only `call`/`stream-open`/`stream-next`/`stream-cancel` reach
[`handleViewerRpc()`](../src/viewer/rpc.ts:38); `asset` is fetched by
[`viewer/page.ts`](../src/viewer/page.ts:1) directly.

## How this was verified

| Claim | Evidence |
|---|---|
| The relay's viewer RPC surface is exactly `call`, `stream-open`, `stream-next`, `stream-cancel` | [`SUPPORTED_OPS`](../src/viewer/rpc.ts:22) + [`handleViewerRpc()`](../src/viewer/rpc.ts:38) |
| Reads are stream ops and are separate from `call` | `stream-*` handling in [`handleViewerRpc()`](../src/viewer/rpc.ts:38); the stream tracker only ever sees `stream-*` ([`StreamTracker`](../src/viewer/streams.ts:40)) |
| `watch-only` drops `call` and lets `stream-open` through, without forwarding the dropped frame | integration tests in [`test/http-ws.test.ts`](../test/http-ws.test.ts:1) (`watch-only 过滤` block) |
| The classification logic itself | unit tests in [`test/policy.test.ts`](../test/policy.test.ts:1) |

## Assumption (must be confirmed on a live DSH 0.3.0 stand)

**Reading does not use `call`.** The classification above assumes the read path is entirely
`asset` + `stream-*`, so denying every `call` in `watch-only` cannot break viewing.

If a live stand shows that some `call` paths are pure reads (e.g. a status/heartbeat query),
then denying all `call` would over-block. The fix is localized: either add those `call` paths
to an allowlist, or move the rule to `call.path` classification in
[`src/viewer/policy.ts`](../src/viewer/policy.ts:1). This is the only place to change.

Verification steps for the stand (metadata only, never contents):

1. Log `op` and, for `call`, `path` for viewer → host RPC in each scenario: page load, reading
   output, submitting a prompt, heartbeat/subscription.
2. Confirm the prompt path is `call` and that page load / reading use `asset` + `stream-*`.
3. If any read uses `call`, extend the allowlist and re-run the watch-only integration tests.

## Relationship to DSH `sessionMode`

DSH registers a `sessionMode` of `view` or `write`. This is **not** `watch-only`:

- `sessionMode: view` is a DSH-side tier the client uses to hide the composer. A viewer can
  still POST `call` to `/__share/rpc` directly; the relay would forward it if not for the policy.
- `watch-only` is a relay policy that actually drops interactive ops.

The two are independent: the relay stores its own `policy` on the share and never derives one
from the other. See [`src/viewer/policy.ts`](../src/viewer/policy.ts:1) and the `policy` column in
[`src/store/index.ts`](../src/store/index.ts:1).
