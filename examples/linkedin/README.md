# LinkedIn presentation adapter prototype

> **Reference architecture prototype (not standalone runnable).** This directory illustrates how a Linux host can wrap
> `linkedin-mcp-server`'s manual login behind an expiring `signin-window` link, but it depends on unpublished
> upstream hooks that are not present in stock releases of `linkedin-mcp-server`.
>
> To run a complete, self-contained synthetic sign-in flow locally right now, use
> [`../demo/README.md`](../demo/README.md).

## What this prototype demonstrates

The files here—[`app.py`](app.py), [`worker.py`](worker.py), [`synthetic.py`](synthetic.py) and
[`test_acceptance.py`](test_acceptance.py)—sketch a child-process presentation adapter on a borrowed X display:

- **Clear ownership split:** `signin-window` owns the authenticated link, noVNC viewer, loopback VNC server and page
  lifecycle (`Windows(..., display=display)` + `LocalBackend` + `Relay`). The upstream application owns browser
  launch, Openbox, profile claim and lease, manual-login detection, portable cookie export, source state,
  restoration and browser shutdown.
- **Child-process isolation:** [`app.py`](app.py) runs [`worker.py`](worker.py) via
  `signin_window.child.run_child(..., kept=True, stop_seconds=45)` with a filtered child environment and private
  config file. Session cookies stay in the application's own profile files; only public progress events cross the
  child pipe.
- **Saving barrier and cancellation:** [`worker.py`](worker.py) calls `begin_saving()` when upstream enters its
  saving phase. The parent moves the window to `saving` before acknowledging, which refuses new viewers and gates
  both directions of any open viewer stream so closing the page leaves publication running. Success requires
  confirmed browser shutdown, source state, the portable cookie file, a `connected` event and exit code `0`.
  Cancellation before saving gives upstream up to 45 seconds to restore its previous session.
- **Scoped link creation:** `POST /link` requires a bearer token (at least 32 characters) and targets only the single
  configured profile; callers cannot supply a profile path. The CLI requires `--synthetic` and never launches against
  a live account.

## Unpublished upstream hooks required

This code is not directly runnable against published `linkedin-mcp-server` releases because [`app.py`](app.py) and
[`worker.py`](worker.py) rely on upstream hooks that have not been released—specifically `viewer_factory` and
`observer` callbacks on `interactive_login(...)` along with profile-claim and session-state helpers
(`ensure_profile_claim`, `load_source_state`, `portable_cookie_path`). The prototype does not add `signin-window` to
the upstream package's dependencies.

## Limits and scope

- **Synthetic boundary only:** [`test_acceptance.py`](test_acceptance.py) exercises the adapter boundary on Linux
  against a local synthetic provider (reload with lease contention, page close while saving, cancellation with
  restoration and export failure). It does not prove live LinkedIn authentication, cross-platform fingerprint
  equivalence, production proxy routing or mobile usability.
- **Dedicated borrowed display:** Because the viewer exposes the whole borrowed X display (`display=...`), the host
  must dedicate that display to login.

See [the API reference](../../docs/reference.md#the-login-service) for `Windows(display=...)` and child-process runner details, and
[`../../PERMISSIONS.md`](../../PERMISSIONS.md) for the ownership model.
