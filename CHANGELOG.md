# Changelog

## [1.2.4] - 2026-12-30

### Fixed

- Use RFC 5737 documentation IP and short synthetic credential fixtures in `tests/test_hosts.py` so public mirror exports pass automated hygiene checks cleanly.

### Upgrade

- Action required: none.
- Rollback: compatible with v1.2.3 and v1.2.2. Library code is unchanged from v1.2.3.

## [1.2.3] - 2026-12-30

### Changed

- `LoginClient` and `BrowserAuth` now disable ambient proxy environment inheritance by default (`trust_env=False`). Callers that intentionally route sign-in or OIDC requests through `HTTP_PROXY`/`HTTPS_PROXY` can opt in with `trust_env=True`.

### Fixed

- Relay lifecycle and teardown: keep expiring, replaced, or evicted links with active or in-flight work tracked until settled, bound and deduplicate background retirement workers and their queue with failure-safe thread startup, avoid spawning threads for idle expired links, and prune stale hourly quota keys without losing admission accounting.
- Window service and child I/O: guard window allocation and state transitions against shutdown and cancellation, enforce per-window monotonic `save_seconds` deadlines concurrently in `close_all()`, keep `cancel_window(keep_reopened=True)` atomic while preserving `Windows.close()` overrides, guard `watching()`, flush pending window releases on all `take_with_receipt()` paths, scrub server secrets from display subprocess environments while preserving `XAUTHORITY` for borrowed displays, abort display startup promptly on cancellation, and drain oversized child stdout lines without uncaught `ValueError`.
- OAuth and OIDC persistence: classify SQLite busy/locked contention as `oauth_busy` across read and transaction boundaries while keeping schema or corruption failures fail-closed, reuse active write transactions in `DirectOAuthManager.touch_browser_session()` while preserving 1-arg `connected()`/`revision()` subclass overrides, commit callback and disconnect mutations atomically with post-exchange revocation outside the owner lock, propagate `BaseException` after recording refresh uncertainty, validate OIDC metadata on cold callbacks, and offload `BrowserStore` SQLite I/O off the ASGI event loop with atomic session rotation.
- URL/host hygiene and automation contracts: share IPv6-safe `hosts.normalize_origin()`, reject control/whitespace characters and malformed dotted-numeric IPv4 literals in `proxy_hosts()` and `host_resolver_rules()`, enforce tile-count/bounds and operational-exception handling in `RecaptchaImageSelectSolver.solve()`, and handle vanished or zombie browser processes in `OwnedBrowserProcess.capture()`.

### Upgrade

- Action required: none.
- Rollback: compatible with v1.2.2. No state or configuration schema changes; callers relying on ambient `HTTP_PROXY`/`HTTPS_PROXY` variables for `LoginClient` or `BrowserAuth` can pass `trust_env=True`.

## [1.2.2] - 2026-12-26

### Changed

- Adapt the ticket demo in four steps, from creating a sign-in link to checking the result. The package page now links to the tutorial, API reference and changelog.

### Fixed

- Send readers to the hosted sign-in sections of all three related projects and check those destinations weekly.

### Upgrade

- Action required: none.
- Rollback: compatible with v1.2.1. The library code and API are unchanged.

## [1.2.1] - 2026-12-26

### Changed

- Try human sign-in locally with a fictional train ticket, a real Chromium viewer and Docker Compose. Includes desktop and phone screenshots and a short walkthrough.
- Find the API contract in the linked reference, with updated integration guides, prerequisites and security guidance. Examples that need unpublished dependencies are marked as prototypes.

### Upgrade

- Action required: None.
- Rollback: compatible with v1.2.0.

## [1.2.0] - 2026-12-23

### Changed

- `OAuthManager.access_token()` restores `status="connected"` without advancing `generation` and raises `OAuthError("oauth_provider_unreachable")` when `refresh_token()` fails with a pre-dispatch `httpx2.ConnectError` or `httpx2.ConnectTimeout` before request bytes leave the client. All post-dispatch failures (write/read timeouts, protocol errors, HTTP errors, post-refresh validation errors, and process crashes) continue to fail closed to `status="uncertain"`.

### Upgrade

- Action required: None.
- Rollback: compatible with `v1.1.0` (callers that only catch `OAuthError` continue to work unchanged).

## [1.1.0] - 2026-12-23

### Added

- `keep_reopened=True` for `LoginClient.close()` and `LocalBackend.close()`, together with `cancel_only=True`: cancel a window unless it signed in before and was reopened. The relay uses it when its host stops. An older login service ignores it and cancels the window, as before.

### Fixed

- A window reopened for another confirmation (`Window.reopen()`) is no longer cancelled when its relay stops or when nobody follows it. It signed in before, so its runner can still hand over what it has; the reopening's own deadline ends it. 1.0.0 cancelled it, and the runner's work was lost.
- A try the login service refuses as busy no longer uses up one of a link's `max_starts` windows. Before, four refusals made the link unusable, and the person needed a new one even once the slot was free.
- `LoginClient.start()` reports busy only for the login service's own answer. A 503 from a proxy in between, which may hide a window that did open, is now a failure and counts.
- `run_child(kept=True)`: a child that ended before its `saving` was acknowledged is judged by its messages and exit code. Before, a sign-in it had completed could be reported as failed on a busy machine.

### Upgrade

- Action required: None.
- Rollback: compatible with `v1.0.0` once no caller passes `keep_reopened=`.

## [1.0.0] - 2026-12-22

_Version policy: first stable release. Nothing documented breaks since 0.21.0; the major version marks the start of semantic versioning._

### Changed

- The documented API is stable: it follows semantic versioning, and applications can depend on `signin-window>=1,<2`.
- A stopping `Relay.lifespan()` cancels its `starting` and `waiting` windows at once (waiting up to 5 seconds for the login service) and leaves `saving` ones to finish. Their links lived only in that process, so nobody could have finished them.
- A newer window for the same `key` waits up to 10 seconds for the older one's slot. Before, it cancelled the older window and was then refused as busy. Of several starts waiting for one key, only the newest goes on.
- `LoginClient.start()` waits up to 45 seconds, longer than the service may need to answer.
- A link's state is `starting` while the login service opens its window.

### Added

- `Windows(abandon_after=...)` (at least 15 seconds; off by default): a `starting` or `waiting` window that nobody has asked for or watched for that long ends `cancelled` with the error `abandoned`, so a caller that crashed, or never got the reply that named its window, no longer holds a slot until the time limit. A `saving` window is never abandoned.
- `POST /logins/{id}/result` accepts a `receipt` (`Windows.take_with_receipt()`): the same receipt gets the same session again for 30 seconds. `LoginClient.result()` sends one, and the relay asks again at its next poll when the reply was lost, instead of losing the sign-in. Without a receipt, and after a success, a session is still handed over once.
- The relay logs a warning when a window opens and `Relay.lifespan()` is not running: a person who signs in there and closes the page loses the sign-in.
- CI runs the whole end-to-end check on noVNC 1.7.0 beside 1.6.0.

### Fixed

- Requests for unknown links are no longer counted once they are refused: a flood kept every one in memory for ten minutes, and one address could use up the shared limit.
- A backend that breaks off or returns an incomplete start reply leaves the link `failed`, so the person can try again, not `starting` for ever.
- An object with an `async def __call__` works as a runner.
- `idna`, which `signin_window.connections` imports, is a declared dependency.

### Upgrade

- Action required: None to keep the current behaviour. Change the dependency to `signin-window>=1,<2`. Mount `Relay.lifespan()` once for the life of the process if you have not (a test that enters it around every request now closes its window in between), and then set `abandon_after=120` on the login service's `Windows`. The relay and the login service can be upgraded in either order.
- Rollback: compatible with `v0.21.0` once no caller passes `abandon_after=` or uses `take_with_receipt()`.

## [0.21.0] - 2026-12-12

### Added

- BrowserAuth.entry starts ordinary sign-in for anonymous HTML navigation, remembers explicit local logout and supports application-approved return pages.
- Provide distinct recovery for declined sign-in, required interaction and temporary provider errors.

### Upgrade

- Action required: None. Applications can adopt entry on anonymous HTML pages and register read-only destinations with return_path.
- Rollback: compatible with 0.20.0. Revert application calls to entry and return_path before restoring 0.20.0. The earlier version ignores the signed-out marker.

## [0.20.0] - 2026-12-08

### Changed

- Disable redundant WebSocket `permessage-deflate` (`compression=None`) in `LoginClient.bridge()`.
- Replace per-frame `_allowed()` calls in `Relay.vnc()` `GuardedSocket` with an O(1) lock-free link-state check and a hard-bounded 250 ms monotonic lease refreshed by `watch()` (gating frames if `watch()` stalls in a slow authorization check, short-circuiting disconnect frames, re-checking viewable state after handshake authorization, and shielding teardown with `anyio.CancelScope(shield=True)`).

### Added

- Add opt-in `xvnc: str | None = None` backend to `Windows` (rejecting empty values, `display=`, or explicit `xvfb=`/`x11vnc=`) so deployments with TigerVNC `Xvnc` can negotiate RFB `ContinuousUpdates` and `Fence` over high-latency links. `Xvnc` is launched loopback IPv4-only (`-localhost -UseIPv6=0 -nolisten tcp`) with `-SecurityTypes None`, `-AlwaysShared`, `-AcceptSetDesktopSize=0`, RFB clipboard/primary selection disabled (`-AcceptCutText=0 -SendCutText=0 -SendPrimary=0 -SetPrimary=0 -AllowOverride=`), and a neutral `-desktop "Sign in"` title.

### Upgrade

- Action required: None. Existing callers continue using `Xvfb` + `x11vnc` by default; pass `xvnc="Xvnc"` to `Windows(...)` to opt in.
- Rollback: compatible with `v0.19.0` once no caller passes `xvnc=`.

## [0.19.0] - 2026-12-07

### Added

- Add `Window.reopen(seconds)` so a runner in `saving` can hand the live view back to the person as an ordinary `waiting` window with `reopened: true` in `Window.public()`, `/view/{id}/state` and `Link.public()` (reserved from `Link.show()`) and a new deadline. Each window allows at most `MAX_REOPENS` (8) reopens and at most the service's window limit (`minutes * 60`) in total granted seconds (each grant is `min(seconds, limit - already granted)`, charged in full when granted); `reopen()` returns `False` once either bound is exhausted, the window is not `saving`, or `Windows.close_all()` shutdown has begun. In every other respect a reopened window behaves like any `waiting` window: closing, replacing, cancelling, restarting or expiring it discards the runner's work in progress.
- Keep the window's view token on `Link` for the life of the window in `Relay` (cleared on close, replace, expiry and completion; never in public state, a page, a log line or a `repr`) so a reopened `waiting` window can be bridged again without re-issuing the token while bridging still requires `waiting` and the token.
- Add `PageText.reopened` and update the sign-in page (and direct `/view/{id}` page) to restore the live view when a window reopens from `saving` to `waiting` and show the dedicated reopened status line while keeping normal `waiting` cancel and restart controls.

### Upgrade

- Action required: none for callers that do not call `Window.reopen()`. Before any runner calls `Window.reopen()`, upgrade the relay side: a relay older than this release drops the view token on `saving` and cannot show a reopened window.
- Rollback: compatible with `v0.18.0` once no runner calls `Window.reopen()`.

## [0.18.0] - 2026-12-06

### Added

- Add optional `Windows(on_window_release=...)` public lifecycle hook for releasing external sidecar resources (for example, temporary file spools) outside the internal window lock with exception isolation.

### Upgrade

- Action required: None.
- Rollback: compatible with `v0.17.1`.

## [0.17.1] - 2026-11-29

### Fixed

- Allow the standard OIDC Back-Channel Logout 1.0 event URI host (`schemas.openid.net`) in public export verification so `v0.17.x` publishes cleanly to the public repository and PyPI.

### Upgrade

- Action required: None.
- Rollback: compatible with `v0.17.0`.

## [0.17.0] - 2026-11-29

### Added

- Add `OIDCConfig.session_max_age` (default `43200` seconds / 12 hours, configurable between `60` and `86400` seconds), decoupled from `id_token.exp` while still validating `id_token.exp` at callback time and preserving 5-minute `require_fresh` step-up.
- Add `POST /connections/backchannel-logout` to `BrowserAuth.routes()` implementing OIDC Back-Channel Logout 1.0 (asymmetric JWKS signature verification with cooldown-gated key-rotation refresh, strict claim and algorithm checks, bounded `logout_tokens` `jti` replay table, and atomic subject/family/pending revocation including legacy pre-migration session rows).

### Upgrade

- Action required: None.
- Rollback: compatible with `v0.16.1`.

## [0.16.1] - 2026-11-29

### Fixed

- Store up to four bounded pending OIDC login attempts per browser cookie in a dedicated `pending_logins` table and atomically claim only the matching `(sid, state)` on callback, preventing overlapping `/connections/login` requests or forged callbacks from clobbering sibling in-flight sign-ins.
- Refresh cookie `Max-Age` on `/connections/login` without rotating `sid`, revoke the session family on hard callback refusal, and emit static reason-code warnings (`oidc_callback_rejected reason=...`) without logging protocol values.

### Upgrade

- Action required: None.
- Rollback: compatible with `v0.16.0`.

## [0.16.0] - 2026-11-28

### Added

- Add `SuiteSource` and `SIGNIN_WINDOW_SUITE_FILE` support in `signin_window.connections` (and `BrowserAuth`) so deployments can mount a directory containing the suite JSON file and reload it automatically whenever `(st_ino, st_mtime_ns, st_size)` changes, without restarting the process. Read/validation errors log a warning and retain the last valid directory in memory; symlinks (`O_NOFOLLOW`) and files over 64 KiB are rejected. Unset `SIGNIN_WINDOW_SUITE_FILE` falls back to `SIGNIN_WINDOW_SUITE`.
- Include the `email` OIDC scope automatically when `email` or `email_verified` is listed in `OIDCConfig.claim_names`.

### Upgrade

- Action required: None. Existing `SIGNIN_WINDOW_SUITE` callers keep working unchanged.
- Rollback: compatible with `v0.15.0`.

## [0.15.0] - 2026-11-27

### Added

- Add optional `home` keyword parameter to `BrowserAuth` (defaulting to `/connections/`) so dedicated browser origins can serve their home page at `/` while keeping OIDC login, callback, and logout routes under `/connections/`. Invalid paths and collisions with `/connections/{login,callback,logout}` are refused.
- Scope `BrowserAuth.middleware()` `PAGE_HEADERS` injection to exact `auth.home` and the unprefixed local `home` path in addition to `/connections/*`, preserving security headers behind prefix-stripping proxies without affecting sibling routes.

### Upgrade

- Action required: None. Existing callers keep `/connections/` by default.
- Rollback: compatible with `v0.14.0`.

## [0.14.0] - 2026-11-27

### Changed

- `Relay.replace()` and `Relay.drain_and_purge()` no longer mark every prior link `closed` before draining. Links are fenced against new starts and viewer access while a drain runs; `closed` is set only when a link is drained, replaced, purged, or left with a requested teardown still in flight. A `saving` link or one that completed during the drain stays open, so its sign-in page keeps working and applications that filter on `closed` keep seeing an in-flight save.

### Added

- `Relay.replace(..., known_completed=...)`: the link ids the caller already saw completed. Any other link found completed during the call returns outcome `completed` instead of being replaced.
- `Relay.drain_and_purge(..., force=True)`: force-closes and purges links still open after the drain attempt and revokes their view tokens. `saving` links are still preserved.

### Fixed

- A refused `replace()` or a partial `drain_and_purge()` left surviving `saving` and newly completed links `closed`, which made their state route unreachable.

### Upgrade

- Action required: None. Applications that relied on a surviving `saving` or newly completed link being `closed` after a refused replace must check `state` instead.
- Rollback: compatible with `v0.13.0`.

## [0.13.0] - 2026-11-27

### Changed

- Redesign connection pages: warmer neutral surfaces, elevated cards, a sticky top bar with the application's mark, restyled buttons (primary is now ink rather than accent), form fields and status blocks, and a matching dark theme. Existing custom properties and class names keep working; new shared properties (`--surface-2`, `--line-strong`, `--accent-soft`, `--radius`, `--shadow`, `--ok`/`--warn`/`--bad`/`--info` families) are available to application markup.
- The fixed page script also closes the app switcher on outside click or Escape, so `SCRIPT_SOURCE` has a new value. Applications that import it need no change.

### Added

- Add `Suite`, `SuiteLink` and `SuiteDirectory` to `signin_window.connections`, and `page(..., suite=...)`: a shared top bar with an app switcher between sibling applications, filtered by the signed-in visitor's identity-provider groups from one deployment-supplied JSON directory. Links are navigation only and must be clean `https://` URLs.
- `BrowserAuth` reads an optional `SIGNIN_WINDOW_SUITE` directory (or `suite=`) and exposes `auth.suite(request)` for `page(..., suite=...)`; a malformed variable is logged and ignored.
- Add a shared component kit for application markup (`badge()`, `card-head`, `actions`, `facts`, `rows`, `steps`, `callout`, `hero`, `grid-2`) and `examples/connection_kit.py`.
- A suite directory may name one `endpoint` address for visitors to copy into another program; applications that opt in show it as a collapsed row with a copy button (`SuiteEndpoint`). A copy button may set its confirmation text with `data-copied`.

### Upgrade

- Action required: none. Applications that assert exact page markup or copy the old script hash must update those expectations.
- Rollback: compatible with 0.12.0; no storage, route or wire-format changes.

## [0.12.0] - 2026-11-27

### Added

- Add native fenced sign-in lifecycle API on `signin_window.relay.Relay` (`SlotReservation`, `LinkSpec`, `ReplaceResult`, `DrainResult`, `KeySnapshot`, `Link._purged`, `reserve()`, `replace()`, `drain_and_purge()`, `snapshot()`, and `is_draining()`) with a deterministic barrier-driven concurrency test suite covering reservation/quota leaks, `saving`/completed protection, stale `replace_id` races, and non-blocking snapshots with `_purged` re-insertion guards.

### Upgrade

- Action required: none.
- Rollback: compatible with 0.11.4 and 0.11.3; additive Relay API with no storage, route, or wire-format changes.

## [0.11.4] - 2026-11-26

### Fixed

- Exclude private Jenkins release test (`tests/test_ci_release.py`) from public mirror export via `.gitattributes` so `0.11.3`'s in-flight token-refresh `connected()` fix can publish to the public mirror and PyPI.

### Upgrade

- Action required: none.
- Rollback: compatible with 0.11.3 and 0.11.2.

## [0.11.3] - 2026-11-26

### Fixed

- Keep `OAuthManager.connected()` returning `True` while an in-process `access_token()` refresh is actively in flight for the same grant generation, preventing background authority reconcilers and `DirectOAuthManager.browser_session()` from mistaking a routine hourly token refresh for authority loss while preserving on-disk `uncertain` crash-recovery semantics and immediate `False` on refresh failure.

### Upgrade

- Action required: none.
- Rollback: compatible with 0.11.2.

## [0.11.2] - 2026-11-26

### Fixed

- Keep `account["generation"]` unchanged in `DirectOAuthManager.finish_direct_callback()` when an already-connected owner signs in on another device or refreshes a browser session for the same subject, eliminating spurious grant-revision churn while preserving generation advancement on first connect, disconnect, and reconnect from `uncertain`.

### Upgrade

- Action required: none.
- Rollback: compatible with 0.11.1.

## [0.11.1] - 2026-11-26

### Fixed

- Construct synthetic malformed preconnect URL test cases dynamically in `tests/test_connection_pages.py` so public-mirror URL and credential scanners do not flag negative test vectors.

### Upgrade

- Action required: none
- Rollback: compatible with 0.11.0.

## [0.11.0] - 2026-11-26

### Added

- Reuse a lazy, thread-safe, refcounted pooled `httpx2.Client` with a stateless cookie jar across `OAuthManager` metadata, JWKS, and owner-proof requests (`close()` defers transport shutdown until in-flight calls finish).
- Add `DirectOAuthManager.prove_owner()` and strict-bool `prove=True` on `current_identity()` / `_identity()` so callers can run owner proof concurrently while keeping default fail-closed behavior unchanged.
- Add optional validated `preconnect` origin support to `signin_window.connections.page()`.

### Upgrade

- Action required: none (additive optional parameters and internal HTTP connection pooling).
- Rollback: compatible with 0.10.1; no stored state or configuration format changes.

## [0.10.1] - 2026-11-26

### Fixed

- Allow up to 10 concurrent multi-device `direct-browser` sessions per owner in `DirectOAuthManager`, bound to a disconnect/revocation-only `session_epoch` so signing in on a second device no longer logs out existing devices while Disconnect and post-revocation reconnects still atomically invalidate every prior session.

### Upgrade

- Action required: none
- Rollback: compatible with 0.10.0; stored `session_epoch` metadata is ignored by older versions and existing grants remain readable.

## [0.10.0] - 2026-11-24

### Added

- Expose active window `layout` (`"phone"` or `"desktop"`) in `Link.public()` (`GET /{id}/state`) and show a one-click layout-mismatch switcher banner when a desktop browser opens a mobile window (or vice versa).
- Add optional plain-text `PageText.notice` inline guidance shown while a sign-in window is starting or waiting, plus a header Restart control (`↻`) that cancels and restarts an active window without losing a just-completed sign-in.
- Promote `Paste` in `static/paste.js` to a direct one-tap control on touch/mobile devices (preserving all clipboard fencing and whole-value validation).

### Fixed

- Aspect-fit the noVNC viewer canvas within both width and height (capped at 1:1 native pixels) on desktop/tablet viewports (`>= 700px`), centered with framed styling, while freezing canvas size during software keyboard opening on touch devices so forms never shrink or clip vertically.
- Hide the mobile `Keyboard`/`Zoom` toolbar on fine-pointer desktop browsers when no paste feedback is active, reclaiming full viewport height.
- Only intercept one-finger drag gestures for local viewport panning when `#signin_viewport` actually overflows, allowing remote drag controls when unzoomed.
- Request crisper noVNC quality (`quality=8`, `show_dot=0`) and poll every 500ms while a sign-in window is starting.

### Upgrade

- Action required: none (additive `layout` field in state JSON and optional `PageText.notice`).
- Rollback: compatible with 0.9.0; no stored state or configuration format changes.

## [0.9.0] - 2026-11-24

### Added

- Separate authenticated `DirectOAuthManager` browser session lifetimes (`browser_idle_lifetime` defaulting to 7 days sliding and `browser_absolute_lifetime` defaulting to 30 days hard cap) from the 10-minute OAuth handshake `LIFETIME`.
- Add `DirectOAuthManager.touch_browser_session(cookie)` to extend idle expiry under the per-owner lock (throttled until >25% of the idle window elapses, capped at `absolute_expires`) while keeping `browser_session()` strictly read-only.

### Fixed

- Reclaim superseded `direct-browser` session rows atomically during callback grant replacement and disconnect so repeated sign-ins cannot exhaust the per-owner capability budget.
- Leave legacy pre-upgrade `direct-browser` cookies without `absolute_expires` unextended, and recheck encrypted `absolute_expires` inside the final callback transaction.

### Upgrade

- Action required: none (applications that want sliding browser cookies should set `Max-Age` to `config.browser_idle_lifetime` on callback and call `touch_browser_session(cookie)` on interactive authenticated routes).
- Rollback: compatible with 0.8.8; existing grants remain readable and browser sessions with `absolute_expires` remain valid under 0.8.8 until their DB `expires` deadline or re-login.

## [0.8.8] - 2026-11-24

### Security

- Require verified `id_token` in OIDC callbacks, record provider `auth_time` for step-up freshness, revoke entire session families atomically on logout, and bind scope in encrypted delegation grants with legacy backfill
- Track `viewer_revoked` on `Link` and terminate both authenticated and capability-only VNC bridges when a link is retired, closing, or saving

### Fixed

- Reconcile sign-in saves that begin between relay polls via atomic `cancel_only` (`POST /logins/{id}/cancel`), enforce `max_links` at admission instead of evicting saving windows, and survive transient `LoginUnavailable` state/result polls (#14)
- Fix profile-lock cancellation leaks, display-startup cancellation draining, and `VIEW_PAGE` `saving` handling in `service.py`
- Cache OIDC metadata/JWKS/client `kid` in `delegation.py`, persist valid refreshes before `minimum_ttl` checks, skip empty SSE events, add SQLite indexes, and add mobile viewport metadata
- Fix `Try again` infinite loop under `reconnect=True` and `max_starts` exhaustion, replace 250ms cancel polling, pause hidden-tab polling in `connections.py`, validate desktop paste whole-value in `paste.js`, and raise `AttemptBudget` `_MAX_BYTES` to 512 KiB for 10,000-entry ledgers

### Upgrade

- Action required: mount `relay.lifespan()` in your ASGI application so retired saving windows finish reconciliation without an open browser page, and ensure `on_signed_in` hooks fence publication against the current account revision/disconnect barrier under the account lock.
- Rollback: compatible with 0.8.7 for ordinary sessions; `AttemptBudget` ledgers that grow past 64 KiB (> ~1,800 entries in a single rolling window) cannot be read by versions before 0.8.8.

## [0.8.7] - 2026-11-23

### Fixed

- Keep tracking sign-in windows that are already `saving` when their link expires, is replaced, or is evicted, while keeping expired and replaced public URLs unusable and removing completed retired entries (#8)

### Upgrade

- Action required: mount `relay.lifespan()` in your ASGI application so retired saving windows finish reconciliation without an open browser page, and ensure `on_signed_in` hooks fence publication against the current account revision/disconnect barrier (for example via `link.context.target`) under the account lock so a retired completion cannot overwrite newer state.
- Rollback: compatible with 0.8.6; no state or configuration format changes.

## [0.8.6] - 2026-11-23

### Fixed

- Parse `text/event-stream` MCP Streamable HTTP `initialize` responses in `OAuthManager._prove_owner` in addition to `application/json`, while retaining all owner-header, session, JSON-RPC id, and error checks.

### Upgrade

- Action required: none.
- Rollback: compatible with 0.8.5; no stored state or public API changes.

## [0.8.5] - 2026-11-23

### Fixed

- Allow `private_key_jwt` OAuth discovery when an identity provider supports RFC 7523 federated client assertions without advertising `private_key_jwt` in `token_endpoint_auth_methods_supported`.

### Upgrade

- Action required: none.
- Rollback: compatible with 0.8.4; no stored state or public API changes.

## [0.8.4] - 2026-11-15

### Fixed

- Restore touch activation of Paste, Zoom and Done in WebKit by preserving the native click while retaining keyboard focus (#10).
- Cover touch activation in Chromium and WebKit, including repeated paste and keyboard dismissal (#10).

### Upgrade

- Action required: none.
- Rollback: compatible with 0.8.3; no stored state or public API changes.

## [0.8.3] - 2026-11-15

### Fixed

- Keep remote sign-in readable on phones with a compact header, on-demand help, Keyboard and Zoom controls, and explicit Paste while typing; physical-device acceptance remains necessary (#10).
- Fit the remote desktop to its width instead of shrinking the whole page when a software keyboard opens; allow one-finger panning of the view and retain two-finger remote scrolling (#10).
- Hide the native keyboard bridge and duplicate editing buttons; Done dismisses the keyboard without submitting the provider's form (#10).
- Fence requested clipboard reads against field changes, viewer replacement and keyboard dismissal. Clipboard access happens only on an explicit paste action (#10).
- Cancel a deferred clipboard read before Tab changes the remote field, while preserving accepted queued edits (#10).
- Keep saving progress visible after the live viewer closes (#10).
- Match the phone's virtual display to Chromium's minimum width so sign-in fields are not cropped on the right (#10).

### Upgrade

- Action required: none.
- Rollback: compatible with 0.8.2; it restores the previous viewer layout without changing stored account or provider state.

[0.8.3]: https://github.com/benjamin-di/signin-window/releases/tag/v0.8.3

## [0.8.2] - 2026-11-13

### Fixed

- Make remote sign-in usable on phones with a visible Show keyboard control, masked transient input and explicit editing keys; bind paced typing to its VNC connection and reject multiline mobile credential paste (#10).
- Preserve every completed native composition when edits arrive rapidly, without a deferred commit overwriting the next edit (#10).
- Keep native typing available when clipboard paste cancels an unfinished composition, and show feedback when queued editing keys cannot be accepted (#10).
- Keep the viewer within the visual viewport when a mobile keyboard opens and dispose of it when the sign-in ends (#10).
- Refuse native edits containing characters the virtual keyboard transport cannot deliver, with visible feedback and no partial credential transmission (#10).
- Cancel clipboard gestures that outlive their original viewer before canvas or native-editor input can send them, while allowing a fresh paste in the current viewer (#10).

### Upgrade

- Action required: none.
- Rollback: compatible with 0.8.1; it restores the previous viewer input behavior without changing saved state.

[0.8.2]: https://github.com/benjamin-di/signin-window/releases/tag/v0.8.2

## [0.8.1] - 2026-11-11

_Publishes the 0.8.0 changes, which the public mirror and PyPI did not receive; the package is unchanged from 0.8.0._

### Upgrade

- Action required: none.
- Rollback: compatible with 0.8.0.

[0.8.1]: https://github.com/benjamin-di/signin-window/releases/tag/v0.8.1

## [0.8.0] - 2026-11-11

### Added

- Add optional host-supplied `PageIdentity` build footers through `connections.page(identity=...)`, `PageText(identity=...)` on relay sign-in, expired and unavailable pages, `build_app(..., identity=...)` on the direct viewer, `BrowserAuth(..., identity=...)` on its local pages and `delegation.register_routes(..., identity=...)` on consent, status and failure pages; a changed build stops connection-page status polling and offers a reload link while preserving the loaded page and unsent forms (#7)
- Show the same version disclosure on Connections and sign-in footers, with keyboard and touch access to the selectable full source revision (#7)

### Upgrade

- Action required: none; applications opt in by supplying their own service, version and full source revision as `identity`.
- Rollback: compatible with 0.7.1 only after removing every `identity` argument named above and every `PageIdentity` import, which 0.7.1 rejects; application state and authentication interfaces are unchanged.

[0.8.0]: https://github.com/benjamin-di/signin-window/releases/tag/v0.8.0

## [0.7.1] - 2026-11-03

### Fixed

- Give link actions the same full-width mobile layout as form buttons, keep long labels within their container and provide comfortable checkbox-label touch targets (#6).

### Upgrade

- Action required: none.
- Rollback: compatible with 0.7.0; application state and authentication interfaces are unchanged.

[0.7.1]: https://github.com/benjamin-di/signin-window/releases/tag/v0.7.1

## [0.7.0] - 2026-11-02

### Added

- Add a sanitized display-only `identity()["label"]`, chosen from `OIDCConfig.label_claim` (default `display_name`), then the provider's name, without treating placeholders as identities (#5).
- Add `BrowserAuth.on_sign_in` and `on_group_refused` callbacks so applications record verified membership changes and distinguish a new sign-in from an older browser session (#5).

### Upgrade

- Action required: none; applications adopting labels or membership callbacks must allow signin-window 0.7 and keep labels separate from account ownership.
- Rollback: compatible with 0.6.0 until an application uses the new label or callback interfaces; remove those integrations before reverting.

[0.7.0]: https://github.com/benjamin-di/signin-window/releases/tag/v0.7.0

## [0.6.0] - 2026-11-02

### Added

- Add `BrowserAuth.fresh`, `require_fresh`, `step_up_url` and `refused`, so applications start fresh-authentication step-up by navigation and explain refused POSTs instead of redirecting a submitted form (#4).

### Fixed

- Keep a verified browser session while a sign-in or step-up is pending; only a successful callback replaces it, and a refused provider identity ends it. Previously an abandoned, cancelled or browser-blocked step-up signed the person out (#4).
- Let a sign-in started near the end of a browser session finish within its own ten-minute window (#4).

### Upgrade

- Action required: applications that answer a sensitive POST with a redirect to `/connections/login?reauth=1` must return `auth.require_fresh(request, ...)` instead. The `form-action 'self'` page policy cancels the hop to the provider after a submitted form. Replace empty 403 responses for sessionless or cross-origin POSTs with `auth.refused(request)`. A sign-in already in progress at upgrade is refused once at its callback; sign in again.
- Rollback: compatible with 0.5.1 for applications that do not call the new methods.

[0.6.0]: https://github.com/benjamin-di/signin-window/releases/tag/v0.6.0


[0.6.0]: https://github.com/benjamin-di/signin-window/releases/tag/v0.6.0

## [0.5.1] - 2026-11-01

### Fixed

- Sign private-key client assertions for the configured issuer with a fresh assertion identifier for every exchange, refresh and revocation.
- Keep the unsafe-activity-link fixture aligned with the reviewed synthetic credential fixture so the public export can publish the optional delegation and connection controls (#2).

### Upgrade

- Action required: none.
- Rollback: compatible with 0.5.0; use 0.5.1 for public package installation.

## [0.5.0] - 2026-11-01

_Yanked: public package publication was blocked by a synthetic test fixture; use 0.5.1._

_Releases 0.4.3–0.4.17 were not recorded by version here; see their tags._

### Added

- Add the optional `delegation` extra with `OAuthConfig` and `OAuthManager` for encrypted per-owner grants, PKCE connection tickets, serialized refresh, durable disconnect and private-key client authentication (8fe8348).
- Add `DirectOAuthManager` for single-consent entry before the owner is known, with signed identity validation, resource owner proof and durable reconnection barriers (214039f).
- Add optional `ConnectionControls` and `controls_panel` for pause, granted scopes and recent activity on hosted Connections pages (1ff25e5).
- Add explicit `callback_path`, `owner_header` and `cookie_name` configuration while preserving existing OAuth defaults (fdf0f41).

### Upgrade

- Action required: none for existing consumers; install `signin-window[delegation]` and configure provider, resource, private storage and application identity to adopt the new APIs.
- Rollback: compatible with 0.4.17 for existing APIs; consumers adopting delegation or controls must retain 0.5.0 until their integration is removed.

[0.5.0]: https://github.com/benjamin-di/signin-window/releases/tag/v0.5.0

## Prior unversioned release notes (through 0.4.17)

- The 1Password reader accepts a 1Password Connect server from the
  environment (`OP_CONNECT_HOST` and `OP_CONNECT_TOKEN`), which takes
  precedence over `OP_SERVICE_ACCOUNT_TOKEN` as in `op` and is passed to `op`
  alone. An explicit `service_account_token` remains the only identity.
- The 1Password reader now passes `OP_CONFIG_DIR` to `op`. Without it, `op`
  failed to create its configuration directory in read-only containers, so
  every credential read failed.
- A sign-in the provider authenticated within the last five minutes now counts
  as a fresh confirmation (`reauthenticated_at` is its verified `auth_time`), so
  a sensitive action straight after sign-in needs no second authentication.
- Sign-out answers with a signed-out page instead of redirecting home.
- Add `PageText(auto_start=True)` for owner-bound links: the window opens on load.

- Add optional, provider-neutral OIDC browser sessions through Authlib, with
  code/PKCE/nonce validation, one-use callbacks, secure opaque cookies, and
  explicit fresh-authentication support. Applications retain account ownership,
  permission checks, credential publication and durable disconnect controls.

- Add provider-neutral authenticated attempts with private owner, requester and
  target context, route authorization, same-origin mutations and continuously
  authorized viewer streams. Existing capability links remain supported.
- Reap viewer pipes on cancellation, remove control while saving, improve status
  accessibility and provide safe local return navigation. Uncertain completion
  no longer claims that nothing was saved.

- Add retained-profile child completion, acknowledged control revocation before
  publication, and configurable cancellation cleanup grace.
- Add a synthetic LinkedIn adapter that preserves upstream browser launch,
  profile leasing, rotation, cookie export and session restoration.

- Add `LocalBackend` for embedded human viewers, and borrow an existing display
  without taking ownership of it.
- Add host lifespans for autonomous window expiry, bounded accepted saves and
  completion reconciliation without page polls.
- Add opt-in page reload recovery and explicit cancellation; retain legacy page
  behavior by default. The remote result-transfer protocol remains unchanged.
- Add an Amazon prototype using application-owned verification and publication,
  with synthetic real-browser acceptance and prepared upstream hooks.

## 0.4.2

- Add passive challenge detection and bounded resolver orchestration. Callers
  still select permitted mechanics and verify application access themselves.
- Expose a filtered Chromium environment for human and maintenance runners,
  and reusable shutdown for explicitly owned browser processes.
- Reject nonregular and oversized private state without blocking; importing
  pure scheduling helpers no longer requires POSIX locks.

## 0.4.1

- Add optional Google sign-in mechanics with configured controls, observations,
  callback checks and injected credential delivery. Application access remains
  the caller's responsibility.
- Add an origin-bound 1Password adapter using only the supplied service identity.
- Add a maintenance browser facade, isolated virtual display and owned Chromium
  lifetime. Browser children receive runtime settings without operator or planner
  credentials; persistent profiles survive clean shutdown and reopening.
- Add the `chromium` extra. Human window, relay and paste APIs keep their existing
  behavior and never import or start optional automation.

## 0.4.0

- Share durable private state, ordered file leases, rolling attempt accounting,
  warm-first maintenance and refresh scheduling.
- Add optional bounded hCaptcha and reCAPTCHA mechanics, typed visual plans,
  native X11 pointer input and safe Chromium profile ownership.
- Require explicit planners in shared challenge mechanics. Applications retain
  identity verification, entitlement checks, state formats and maintenance policy.

[0.5.1]: https://github.com/benjamin-di/signin-window/releases/tag/v0.5.1
