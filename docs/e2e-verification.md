# Verification report

Real-service checks run against a deployed relay: real systemd service, real `users.yaml`, real
signing secret, real DSH host. Personal host names, paths, and account names are omitted.

## 1. Environment

| Item | Value |
|---|---|
| Service | `dsh-liveshare-relay.service` (systemd, always on) |
| Listen | `127.0.0.1:8787`, TLS reverse proxy in front |
| Data directory | dedicated 700 directory (SQLite + `users.yaml` + `relay.env` 600) |
| Config | environment file with a real signing secret |
| Users | one account with `owner` + `viewer` roles |

## 2. Security checks (real port)

| Attack | Expected | Observed |
|---|---|---|
| Anonymous `POST /__liveshare/owner-authorize` | 401 | 401 |
| Anonymous `GET /__liveshare/requests` | 401 | 401 |
| Anonymous WebSocket upgrade | 401 | 401 |
| Upgrade without owner credential | 401 | 401 |
| Upgrade with a forged owner credential | 401 | 401 |
| Upgrade with a valid credential | 101 | 101 |

The three flaws of the unauthenticated third-party relay (anonymous credential issuance, arbitrary
Bearer registration, no ownership check) are all closed.

## 3. Authorization chain

```
1) owner login                     -> 302 + relay_owner_session cookie
2) GET authorize page              -> CSRF token
3) POST authorize (with CSRF)      -> one-time code
4) POST owner-credential           -> signed credential (code + verifier + instanceKey)
5) owner decodes credential        -> subjectId / displayName / expiresAt
```

The credential format is exactly what the DSH owner half expects.

## 4. Share management

| Operation | Result |
|---|---|
| `POST /__liveshare/share/claim` | `{"claimed":true,...}` |
| `GET /__liveshare/requests` | ACL snapshot (`accessMode`, `allowedSubjectIds`, `sessionMode`, version) |
| `DELETE /__liveshare/share` | `{"stopped":true}` |

## 5. Viewer side

| Scenario | Expected | Observed |
|---|---|---|
| Viewer login | 302 | 302 |
| Unauthenticated viewer page | 302 to login | 302 |
| Signed-in viewer, stopped share | 410 | 410 |
| Signed-in viewer, unknown share | 404 | 404 |
| Unauthenticated RPC | 401 | 401 |
| `GET /__liveshare/context`, live share | 200 + `capabilities.online=true` | 200 |
| `GET /__liveshare/context`, unknown share | 404 `share-not-found` | 404 |
| `GET /` without `shareId` | relay share directory | 200 |
| `GET /__liveshare/auth/start` | 302 to viewer login | 302 |

## 6. End-to-end with a real DSH host (0.2.2-rc.5)

- A share created in DSH registers over WebSocket and persists in `shares`.
- The share link opens the viewer page, injects the carrier, and renders the shared Session.
- A reload within the stream idle TTL renders the Session again (no 429 storm, no empty shell).
- `/__liveshare/context` returns `online`, `sessionMode`, owner identity, and DSH version; the
  "invalid link" banner does not appear.
- Stopping the share makes the page report `share-stopped`; revocation and expiry are checked per
  request.

## 7. Not covered here

Behaviour of tool execution inside the shared turn (view/write tiers, fork), owner restart
re-registration, and multi-viewer concurrency are covered by the owner half and by the automated
tests in `test/`; they are not asserted by this manual report.

## 8. Session access policy — stand check (pending)

Not yet re-run against the deployed relay; the automated tests in `test/http-ws.test.ts` cover the
same wire behaviour. Run these with the `web` profile and the `dsh-liveshare-policy` plugin
installed:

| Scenario | Expected |
|---|---|
| Share policy `watch-only`, viewer page loaded | notice banner `#liveshare-policy-notice` shows «Действует политика доступа к сеансу «Только просмотр»…» (language from `<html lang>`), no overlap with `#liveshare-viewer-status` |
| Same page, DSH appearance = Dark | banner is readable: light text on a dark surface (`rgb(44, 44, 46)` / `rgb(249, 250, 251)`, border `rgba(255, 255, 255, 0.12)`); switching Light ↔ Dark while the banner is visible recolors it without a reload |
| Same page, composer left active | session list and output keep updating; streams stay alive |
| Submitting a prompt in `watch-only` | toast shows «Действует политика доступа к сеансу «Только просмотр»: сообщение не отправлено. (liveshare/watch-only-denied)»; the draft is kept; the host never receives the frame |
| Policy flipped back to `interactive`, then focus/visibilitychange on the viewer tab | banner disappears, sending works again, no reload |
| User with the `watch-only` role on an `interactive` share | banner and refusal use the account wording («Для вашей учётной записи…», «Ваша учётная запись…») |
| `GET /` share directory | `watch-only` shares carry the `Только просмотр` badge with the tooltip |
| Viewer page with the `dsh-liveshare-policy` plugin installed | no «Управление доступом LiveShare» sidebar item and no owner-route error on the viewer page |
| `watch-only` is set, then DSH restarts (or the tunnel reconnects) | the stored policy is still `watch-only` (`GET /__liveshare/share/policy` → `watch-only`), the viewer page still shows `#liveshare-policy-notice`, the plugin panel shows «Только просмотр», and no new `share.policy.changed` audit event appears |
