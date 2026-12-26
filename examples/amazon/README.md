# Amazon remote human sign-in prototype

> **Reference architecture prototype (not standalone runnable).** This directory illustrates how an MCP server can
> compose `signin-window` with `amazon-orders` and `amazon-orders-mcp`, but it depends on unpublished upstream hooks
> that are not present in stock releases of those packages.
>
> To run a complete, self-contained synthetic sign-in flow locally right now, use
> [`../demo/README.md`](../demo/README.md).

## What this prototype demonstrates

The files here—[`app.py`](app.py), [`adapter.py`](adapter.py), [`synthetic.py`](synthetic.py) and
[`test_acceptance.py`](test_acceptance.py)—sketch an embedded, kept-session integration:

- **Kept session boundary:** `signin-window` supplies only the interactive display (`Windows`), expiring link and
  noVNC viewer (`LocalBackend` + `Relay`). The application retains its own cookie jar and publication logic; no
  cookie payload crosses an HTTP result endpoint.
- **Isolated browser environment and host confinement:** [`adapter.py`](adapter.py) passes a minimal child
  environment via `window.env(...)` (never mutating the host process's `DISPLAY`), applies browser hardening
  (`LAUNCH_ARGS`, `harden_sync`) and restricts requests to allowed hosts via Playwright routing.
- **Explicit lifecycle and generation fencing:** The runner calls `window.waiting(host)` once the sign-in page is
  ready, `window.saving()` before verification and publication (closing viewer control while publication finishes)
  and `window.finish("connected")` only after the candidate session is accepted. A per-site generation counter
  rejects superseded attempts so an older window cannot overwrite a newer session.
- **Credential hygiene:** [`app.py`](app.py) refuses stored credentials in config and refuses `AMAZON_*` environment
  overrides, keeping human sign-in separate from automated credential configuration.
- **Loopback synthetic provider:** [`synthetic.py`](synthetic.py) serves a local sign-in flow on loopback with no
  real account, password, OTP or external network traffic.

## Unpublished upstream hooks required

This code is not directly runnable against published `amazon-orders` / `amazon-orders-mcp` releases because it calls
three upstream extension points that have not been released:

1. `PlaywrightBrowserLogin.launch_env()` and launcher environment forwarding.
2. `AmazonSession.import_cookies()` with isolated verification before saving.
3. `SavedSession.sign_in_with(callback, site)` for application-owned sign-in.

The example never imports private upstream internals, and the upstream packages would acquire no `signin-window`
dependency.

## Limits and scope

- **Not qualified for live Amazon sign-in:** `--amazon` requires the managed browser policy (`policy_installed()`)
  and has not been qualified against live Amazon accounts.
- **Single-process writer boundary:** This prototype assumes one application process and one publisher per session
  root. A thread-level cookie-file lock does not coordinate arbitrary external CLI or multi-process writers, and a
  revision check during import is not a cross-process compare-and-swap.
- **No cross-restart continuity:** Process restart does not preserve an active sign-in browser window.

See [the API reference](../../docs/reference.md#embedded-human-viewing) for the embedded `LocalBackend` API and
[`../../PERMISSIONS.md`](../../PERMISSIONS.md) for the ownership model.
