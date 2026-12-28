# Protocol gaps

What this relay knows about the LiveShare wire, what it does not, and how each unknown is handled.

Every entry states **how it was verified**. An entry marked "unverified" is a real risk: the relay
must fail closed rather than guess.

## Verified

| Item | Contract | Evidence |
|---|---|---|
| Protocol version | `1` | `tunnel-protocol.ts:14` `LIVESHARE_PROTOCOL_VERSION = 1` |
| Relay frame types | `share-rpc`, `share-rpc-cancel`, `share-access-state`, `share-rpc-res` | `tunnel-protocol.ts:249` + `parseGatewayFrame` |
| Frame id | positive safe integer, else the frame is dropped | `tunnel-protocol.ts:frameEnvelope` |
| Owner credential format | `<base64url(JSON)>.<signature>`, split on the **last** dot | `owner-credential-file.ts:74-107` |
| Owner credential `expiresAt` | **number** (epoch ms), not a string | `owner-credential-file.ts:92` |
| PKCE method | S256 only | `owner-authorization.ts:105` |
| `POST /__liveshare/owner-credential` | `{code, code_verifier, instanceKey}` → `{credential}` or `{error}` | `owner-http-routes.ts:244-268` |
| `code-replayed` | must be returned verbatim | `owner-http-routes.ts:262-268` |
| `GET /__liveshare/owner-credential` | `{supported: true, ownerCredentialExpiresAt?}`; `supported` strictly boolean | `tunnel-supervision.ts:762-765` |
| `POST /__liveshare/share/claim` | `{claimed: true, ownerCredentialExpiresAt?}`; `claimed` strictly boolean | `tunnel-supervision.ts:802-805` |
| `GET /__liveshare/requests` | flat ACL object (`version`, `accessMode`, `allowedSubjectIds`, `sessionMode`, `policy`, `allowsFork?`, `expiresAt?`); owner merges `type: 'share-access-state'` | `relay-authority.ts:180-186` |
| `DELETE /__liveshare/share` | 404 counts as success | `tunnel-supervision.ts:487-497` |
| Stream idle TTL | `120_000` ms | `viewer-lifecycle.ts:32` |
| `accessMode` runtime values | `open`, `selected` only; `approval` is retired and maps to `selected` | `owner-persistence.ts:254-255` |
| Registration query params | `shareId`, `sessionId`, `protocolVersion`, `capabilities`, `allowedSubjectId` (repeatable), `policy` (relay-only, optional), … | `registration-url.ts` |
| Registration `policy` parameter | relay-only additive parameter, absent by default: `registrationUrl()` in `dsh-experimental-liveshare` never sets it and the host has no policy concept (`relay-authority.ts` never reads `policy`); an absent parameter therefore means *keep the stored policy*, an explicit value applies (and is audited as `share.policy.changed` with `via=register` when it differs) | `owner-gateway/registration-url.ts:26-64`; `parseRegistration` in `src/owner/registration.ts`; live relay DB 25.12.2026 — `owner.registered` reset `watch-only` → `interactive` until plan 12 |
| Rejection timing | must be an HTTP status **before** the 101 | `tunnel-protocol.ts` comment |
| `GET /__liveshare/context` | relay answers, not the owner: `200` with `capabilities.{online,sessionMode,sessionModeReason?,fork,ownerDisplayName?}` + `ownerDisplayName?` + `ownerSubjectId?` + `dshVersion?` + `viewer.{subjectId,displayName}`; `401 {error}` unauthenticated; `404 {error}` unknown share | `dsh-experimental-liveshare@0.2.2-rc.5` `src/client/viewer-context.ts` + `viewer-status.ts`; verified live 2026-11-21 against a deployed relay and a DSH 0.2.2-rc.5 host |
| Relay-only fields in `context` | additive `capabilities.policy` (`interactive` / `watch-only`) and `capabilities.watchOnly` (effective: share policy `watch-only` or the reader lacks `canInteract`); present only in the `access.ok` branch; read by the relay's own notice script on the viewer page, ignored by the DSH client (it reads only `online` / `sessionMode` / `sessionModeReason` / `fork` / `ownerDisplayName`) | `src/viewer/context.ts` `buildViewerContext`; `ViewerContext` parsing in `dsh-experimental-liveshare@0.2.2-rc.5` `src/client/viewer-context.ts`; re-check on DSH upgrades |
| Viewer refusal shape | `403 {"error":{"code":"liveshare/watch-only-denied","message":"…"}}`: the carrier reads the **object** form and validates `code` against `codeShaped = /^[a-z][a-z0-9-]*(\/[a-z0-9-]+)*$/`; a bare string (the old `watch_only_denied`) degrades to `liveshare/relay-error` and loses the message, which is what the viewer then sees as `Relay answered HTTP 403`. `message` is localized from `Accept-Language` (`ru` / `en` / `zh`) | `installViewerCarrier()` in `@deepseek-ai/dsh-experimental-liveshare-protocol` (`viewer-carrier.ts` error parsing); `src/viewer/rpc.ts` + `src/viewer/messages.ts` |
| Viewer page `<head>` scripts | the relay inserts two `<script>` tags into the owner page's `<head>`: the carrier first (the shell bundle needs `__DSH_TRANSPORT__` installed before it runs), then its policy notice script (`#liveshare-policy-notice`, reads `/__liveshare/context`). Both are escaped against `</script` | `src/viewer/page.ts` `injectHeadScripts`; `viewer-carrier.ts` ordering comment |
| Viewer state codes in `context` | stopped/expired/denied must be `200` + `capabilities.sessionModeReason` = `share-stopped` / `share-expired` / `viewer-not-authorized`; a `410` or `403` leaves the page at `connecting` because the client only maps `404` and `401` | `viewer-status.ts` `SHARE_END_STATES`, `viewer-capabilities.ts` `PAGE_WIDE_REFUSALS`, `locales.ts` `viewer.reason.*` |
| `GET /__liveshare/auth/start` | viewer sign-in entry the client builds (`viewer-session-plugin.ts`); relay aliases it to its own viewer login with the same `returnTo` | `src/client/viewer-session-plugin.ts:71-77` |
| Context read cadence | every page mount and every share re-read; `capabilities.online` must be computed per read, never cached | `viewer-session-plugin.ts` `readViewerContext` call sites |
| Context redaction for denied readers | stopped/expired/ACL-denied readers get only `capabilities.{sessionMode,sessionModeReason}` + `viewer`; owner name, DSH version, online state and fork switch are omitted (the relay-only `policy` / `watchOnly` fields are omitted there too — an unauthorized reader has nothing to be warned about) | `viewer-status.ts` reads only the reason; the rest is display-only |
| `stream-cancel` authorization | owner answers `viewerReadOnlyAnswer` unless the cancel comes from the stream's original actor (`sameActor`); the relay therefore stores the opening actor with every tracked stream and cancels as that actor | `viewer-dispatch.ts` `case 'stream-cancel'` |
| Stream id collisions | stream ids belong to the opening page; the owner lets a later open of the same id replace the earlier one; the relay rejects a cross-viewer same-id open with `409 stream-conflict` instead of transferring ownership | `viewer-dispatch.ts` "the older one loses its stream to this open" |
| `GET /health` (and `/__liveshare/health`) | `{ok, version, protocolVersion, release_id}`; the viewer client reads `release_id` (or `git_sha`) only to display the relay build | `viewer-context.ts` build read |
| Owner policy endpoint | `GET`/`PUT /__liveshare/share/policy?shareId=` authenticated by `x-liveshare-owner-credential`; `PUT` body `{policy}`; `200 {shareId,policy,accessVersion}`; codes `400`/`401`/`403`/`404`/`405`; `410` (`share-stopped`/`share-expired`) for `PUT` only and after the ownership check; `GET` returns `200` for any existing own share including stopped/expired; owner-bound write via `ShareStore.setPolicyByOwner` | `src/owner/endpoints.ts` `handleGetSharePolicy` / `handleSetSharePolicy` |
| Viewer `call` read/interactive split | Viewing is not only `stream-*`: the session list, state and pages are `call` with `path` `/api/<namespace>/<method>`. The viewer carrier builds those paths; the host derives the endpoint from the `/api/` suffix and classifies `session/prompt` / `session/cancel` as `reader-session-input`. The relay therefore drops only those two endpoints in `watch-only` and forwards every other `call` | `installViewerCarrier()` in `@deepseek-ai/dsh-experimental-liveshare-protocol`; `VIEWER_ENDPOINT_CLASSES` + `answerCall()` in `@deepseek-ai/dsh-experimental-liveshare`; live stand DSH 0.3.0-rc.4 (see `docs/protocol-notes.md`) |

## Unverified

These are not implemented yet. Each must be resolved before the phase that needs it.

| Item | Why it matters | Needed by | How to verify |
|---|---|---|---|
| Repeated `claim` by the same owner | Response shape and whether it is idempotent | P2 | Read `tunnel-supervision.ts` claim loop; test against a real owner |
| `audit` response schema | The owner parses it into a share audit view | P2 | `owner-share-operations.ts:791-805` + `readShareAudit` |
| `ownerProviderId` / `ownerTenantId` → identity key | Wrong normalization silently admits or denies the wrong viewer | P2 | Read `relay-authority.ts` `accessSummaryForAcl`; test with a real owner |
| Stream EOF semantics | A viewer page needs to know when a stream ended normally | P3 | `viewer-lifecycle.ts` stream release paths |
| Viewer RPC refusal statuses | Each refusal must carry its own status and code | P3 | `viewer-read.ts` / `viewer-dispatch.ts` refusal paths; compare `statusForReason` |
| `capabilities` response format | The owner compares declared capabilities | P2 | `tunnel-supervision.ts` probe paths |
| Owner-authorize remaining form fields | The GET page must render what the owner's popup expects | P2 | `owner-authorization.ts` + a real owner login |

## Deliberate non-goals

- **`direct-connection` capability**: not implemented, not declared. A relay that declares it must
  actually serve viewers without a relay hop.
- **`actor-credential` capability**: not implemented, not declared. The relay asserts the actor
  itself; it does not forward an owner-verifiable credential.
- **`approval` access mode**: retired upstream. Mapped to `selected`, never surfaced as a third mode.
