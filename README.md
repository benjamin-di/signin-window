# signin-window

Human sign-in windows, reusable session-maintenance primitives and optional
bounded browser-challenge mechanics for self-hosted applications.

Let a person sign in to a website **themselves**, from their own browser or phone, in a browser window that runs on
your server. Your server keeps the session afterwards; the password, the one-time code and the site's checks stay
with the person.

It is made for [MCP](https://modelcontextprotocol.io) servers and other headless services that act on a site for
someone (shops, rides, photos, mail) but should never hold their password or automate a sign-in. Your assistant
calls a tool, gets a one-time link, and gives it to the person. They open the site's own sign-in page through that
link, and the page notices when they are in.

```
person's browser ──https──> your server (relay) ──private network──> login service
  the link's page              /connect/<id>                          Xvfb + x11vnc + Chromium
  noVNC viewer  <──────────── live view (WebSocket) ────────────────  on the site's sign-in page
```

- **The login service** (`signin_window.service`) runs sign-in windows: a virtual display, a remote-desktop server
  on loopback, and your *runner*, which opens the site's sign-in page on that display (with Playwright, say) and
  waits until the site has signed the person in. It stays on a private network, behind a bearer.
- **The relay** (`signin_window.relay`) runs in your server: one-time links, their page, noVNC's files and the live
  view, carried through to the login service. When the window ends, your hook stores the session.
- **The input add-on** provides a visible Show keyboard control for phones and desktop paste with Ctrl+V (Cmd+V).

The human window and relay APIs never click, type or fill a page: the person
does every step of the sign-in. They never import optional automation modules.

Applications can also use the session-maintenance primitives and explicitly
configured challenge mechanics described below. These are separate capabilities:
enabling a human sign-in link never enables automated interaction.

## Embedded human viewing

An application can keep its browser, verification and session publication together
and use the viewer without a separate HTTP login service:

```python
from signin_window.client import LocalBackend
from signin_window.page import PageText
from signin_window.relay import Relay
from signin_window.service import Windows

# Inside the host's async lifespan, on its event loop:
windows = Windows(application_login_runner, save_seconds=45)
relay = Relay(
    LocalBackend(windows, "/opt/novnc"),
    "https://mcp.example.com/connect",
    text=PageText(service="Example", reconnect=True),
)
# Mount relay.routes("/connect"), then hold both contexts for the host lifetime:
# async with windows.lifespan(), relay.lifespan():
#     yield
```

The application runner calls `waiting(host)` when its login page is ready,
`saving()` before verification/publication, then `finish("connected")` only after
the application accepts the session. No session payload needs to cross the viewer
boundary. `LocalBackend`'s synchronous methods run on worker threads; the relay
dispatches them there. Browser children should receive the window's display in
their own environment; never change the host process's `DISPLAY` for a login.

`Windows(display=":99")` borrows an existing local display (one slot). It owns its
VNC child, not that display, window manager, browser or persistent profile. The
normal mode still creates an isolated Xvfb display per window.

The window lifespan enforces expiry without requests and drains accepted saves
on shutdown, within `save_seconds`. Pass `on_window_release=callback` to
`Windows(...)` to release external sidecar resources (for example, a file spool)
when a window is abandoned, fails, expires, is evicted after `ENDED_TTL`, or is
explicitly closed with `cancel_only=False` (including after `take()`). It is
at-least-once, never fires on `take()` itself, runs outside the internal window
lock, and logs/swallows callback exceptions so cleanup errors never disrupt the
watchdog. Synchronous runners must honor cancellation
and bound their I/O; a Python thread cannot be forcibly stopped. The relay
lifespan reconciles completion without page polling; `relay.app()` installs it
automatically. When mounting routes, install it explicitly in the parent lifespan.

`PageText(reconnect=True)` reattaches a reloaded page and provides explicit Cancel.
Closing the page keeps the attempt until Cancel or its original deadline; it does
not add an unbounded session or renew the deadline. The default retains the older
page-close cancellation behavior. Accepted saving closes browser control and
continues independently of the viewer. Applications own stale-attempt checks and
publication locks.

[`examples/amazon`](examples/amazon/README.md) demonstrates this boundary against
a local synthetic provider and upstream Amazon tools. It requires the proposed
upstream hooks described there; it is not a production deployment configuration.
The existing HTTP handover protocol is unchanged: acknowledged remote transfer is
separate work, and is not needed for the embedded kept-session integration.

See the [roadmap](ROADMAP.md) for planned reliability, reconnect and maintenance
improvements, including the scope of 1Password and passkey support.

## Authenticated sign-in attempts

The [permissions model](PERMISSIONS.md) separates browser identity, attempt
ownership, provider-account management and an agent's API access. Applications
own those policies; using a sign-in window grants no agent permission.

Hosts with an existing browser session can protect sign-in links without adding
an identity-provider dependency to this package. Supply `Relay(authorize=...)`
and pass a private `AttemptContext(owner=..., requester=..., target=...)` to
`create()`. The host assigns opaque references from verified identity, account
bindings and application revisions, never from untrusted request fields. They
are absent from public state, backend start parameters and the link's repr.

`authorize(connection, link, operation)` returns exactly `True` to permit access;
it may be async. Operations are `page`, `start`, `state`, `cancel`, `novnc` and
`vnc`. The hook runs on every protected route, before forwarding either direction
of a viewer stream, and periodically while a stream is idle. Denials close the
stream and reveal no account label. Hook errors deny access and log only their
exception type; async decisions have a five-second bound. Synchronous hooks must
not block. The host owns login redirects, session expiry and current permissions.
Authenticated POSTs and WebSockets require an exact same-origin `Origin` header
matching the configured public URL; configure proxies to preserve it.

The default capability-link mode remains available for existing applications.
Once an authorization hook is configured, missing context or failed authentication
never falls back to capability access. Missing owner context is refused at link
creation. A GET preview never starts a browser.

Use `PageText(reconnect=True, return_url="/connections/")` for reload recovery,
explicit cancellation and local return navigation. Saving removes the live view
and may complete after the page closes. A sign-in attempt is not a durable account
connection: the host checks provider identity, entitlement and revision before
publication and reads lasting connection health from its own backend. On restart,
in-memory attempts are unavailable; the host reconciles saved application state
and does not claim an unknown browser can be resumed. Remote result transfer keeps
its existing contract and is not made transactional by authentication.

The [existing-session example](examples/authenticated.py) illustrates the public
boundary. The Google Photos application supplies a standard OIDC connection
screen using the same hooks; issuer configuration, permissions and session data
belong to that host. Ordinary applications can keep their own authentication.

## Session maintenance

`signin_window.sessions` supplies durable attempt accounting, warm-first upkeep
and refresh scheduling without choosing a site's session format or policy.
It starts no worker and reads no credentials. Applications own account checks,
holds, schedules, session verification and publication.

```python
from pathlib import Path
from signin_window.sessions import AttemptBudget, WarmFirst

budget = AttemptBudget(Path("/private/state/example-account/attempts"))


def sign_in_once():
    if not budget.reserve("example", limit=1):
        raise RuntimeError("sign-in budget exhausted")
    # Call the application's explicitly authorized sign-in adapter here.


# Supply application callbacks and its positive signed-out exception:
# flow = WarmFirst(refresh_and_verify, sign_in_once, signed_out=SignedOut)
# published_generation = flow.run()
```

`WarmFirst` calls `refresh` first. Only the supplied signed-out exception permits
one sign-in and one subsequent refresh; transient failures, challenges and
inconclusive evidence propagate without signing in. `SessionStillDead` means
the new session remained signed out; the application should retain an operator
hold. `refresh_due` coordinates regular checks, failure spacing and bounded
early-refresh requests. No helper treats a successful sign-in as entitlement
to application content.

`AttemptBudget` records a reservation before dispatch under a process-safe
lock. It retains interrupted and failed attempts. The default rolling window
is 24 hours; files use `{"attempts": ["2030-01-01T00:00:00+00:00"]}`. Malformed
or symlinked state fails closed. Keep each tenant/account's root separate and
preserve its ledger during upgrades. `signin_window.state` provides atomic
private writes and bounded regular-file reads; `signin_window.leases` provides ordered session, attempt and
profile leases. All processes sharing a profile must use the same lease path.

## Optional challenge automation

Install `signin-window[automation]` for typed visual plans and bounded hCaptcha
and reCAPTCHA image-grid mechanics. Importing these modules starts no browser
or model request. The caller supplies the browser, a `VisionPlanner`, explicit
authorization and site-specific acceptance checks. There is no built-in model
account, credential store or implicit planner fallback.

- `signin_window.automation.hcaptcha.HCaptchaVisualMechanic` accepts an explicit
  planner and acceptance probe; only independently observed acceptance succeeds.
- `signin_window.automation.recaptcha.RecaptchaImageSelectSolver` handles a
  visible image grid; its result only says the challenge cleared.
- `signin_window.automation.plans` validates bounded grid, point and drag plans.
  A slow planner cannot apply an action to a replaced challenge task.
- `signin_window.automation.detection.detect_challenge` passively classifies
  challenge surfaces. `automation.resolver.ChallengeResolver` dispatches only
  the caller's configured mechanics, with explicit mode and deadline. A cleared
  challenge still needs the application's independent access check.

Keep human and automated runners separate. Credential entry, CAPTCHA handling,
and application-content verification require their own explicit policy. The
mechanics never establish account identity or content access themselves. Private
diagnostic images and session state must remain outside logs and repositories.

Profile preparation and shutdown helpers in `signin_window.automation.profiles`
refuse to steal a live or foreign browser's profile. `OwnedBrowserProcess`
captures an owned child through a Linux pidfd, so cleanup cannot signal a reused
PID. Hold the shared profile lease before preparation and through browser exit.
These helpers and native pointer input require Linux; importing the base window
and relay APIs does not import them.

When adopting an existing maintenance system, retain its session formats,
attempt-ledger files, holds and profile paths. Upgrade all processes sharing a
profile together if their lease naming changes. Rehearse with synthetic state
and test successful reuse, interrupted work, stale candidates and concurrent
writers. No helper automatically acknowledges a hold or resets an attempt budget.

## Install

```sh
pip install signin-window
```

Python 3.11 or later. The login service runs on Linux with `Xvfb`, `x11vnc`, noVNC 1.5 or later (its static files; CI checks 1.6.0 and 1.7.0)
and a browser; [`examples/minimal/Dockerfile`](examples/minimal/Dockerfile) builds one. Use Debian trixie's Xvfb and
x11vnc (CI runs the end-to-end check there): on Ubuntu 24.04's, the live view showed the window but no click or key
reached it.

## The login service

A runner gets a `Window`. It opens the sign-in page on the window's display, calls `window.waiting(host)` once the
page is up (the live view opens only then), and returns the session when the site has signed the person in:

```python
import asyncio

from playwright.async_api import async_playwright
from signin_window.browser import LAUNCH_ARGS, harden
from signin_window.hosts import allowed, host_resolver_rules
from signin_window.service import Windows, build_app

HOSTS = ("example.com",)


async def sign_in(window):
    async with async_playwright() as p:
        context = await p.chromium.launch_persistent_context(
            window.temp_profile(),
            headless=False,
            env=window.env(),
            no_viewport=True,
            args=[f"--host-resolver-rules={host_resolver_rules(HOSTS)}", "--window-position=0,0", *LAUNCH_ARGS],
        )
        await harden(context)
        await context.route("**/*", lambda r: r.continue_() if allowed(r.request.url, HOSTS) else r.abort())
        page = await context.new_page()
        await page.goto("https://www.example.com/signin")
        window.waiting("example.com")
        while not window.cancelled.is_set():
            cookies = await context.cookies()
            if any(c["name"] == "session" for c in cookies):
                return {"cookies": cookies}  # handed over to the server, once
            await asyncio.sleep(1)


app = build_app(Windows(sign_in), token=TOKEN, novnc_dir="/opt/novnc")
```

[`examples/minimal/login_service.py`](examples/minimal/login_service.py) is the complete version.

### Locking the browser down

The window is a real browser in front of a person: `signin_window.browser` makes it show the site's sign-in and
nothing else.

- `LAUNCH_ARGS` (kiosk mode): no address bar, tabs, menus or window frame, and every window fills the display (which
  has no window manager). DevTools stay closed.
- `POLICY`, Chromium's managed policy: the image installs it as root (`python -m signin_window.browser
  install-policy`; `check-policy` tests for it, and `policy_installed()` lets a service refuse to open a window
  without it). Chromium does not offer to save passwords or fill addresses and cards, and opens no local files,
  file dialogs, downloads, printing, browser sign-in or sync; its own pages (new tab, history, settings) and `file:`,
  `data:` and `view-source:` addresses are blocked.
- `harden(context)` (`harden_sync` for Playwright's sync API): closes a tab or window opened with Ctrl+T or Ctrl+N.
  Kiosk mode reaches the windows of a persistent context only: for `browser.new_context()`, call
  `harden(context, browser)`, which makes its windows full screen (kiosk mode keeps them so) and closes windows
  opened outside it.

None of this changes what a page sees of the browser, so a site may still offer a passkey, which cannot work in a
remote window. Removing WebAuthn from the pages would hide the offer, but a Chrome without it contradicts itself where
sign-in pages' bot checks look; DevTools' WebAuthn environment keeps it but makes sites show a passkey button instead.

`scripts/browser_check.py` checks all of it in a real Chromium; CI runs it on every change. In your route check, tell
the page's own address from what it loads with `hosts.top_level(request)`: Playwright has no frame yet for a popup's
first page, and asking for it raises.

A window ends in one of two ways:

- **Hand-over**: the runner returns the session. It waits up to five minutes to be taken, once, by the server, then
  it is dropped. The login service keeps nothing.
- **Kept**: the runner keeps the session itself (a browser profile it refreshes, a snapshot it writes for the server
  to read) and calls `window.finish("connected")`, or another final state of its own such as `"wrong_account"`.
  `window.report(account=...)` adds public fields to the window's state. Once the person is signed in, call
  `window.saving()` while you keep the session: the live view closes and closing the window no longer interrupts
  you. If the site asks for another confirmation (such as a code or app approval) while saving, call
  `window.reopen(seconds)` to return the window to `waiting` with `reopened: true` in its public state and a new
  deadline. A reopened window is an ordinary `waiting` window in every other respect: closing, replacing, cancelling,
  restarting or expiring it works just like any `waiting` window and discards the runner's work in progress. Only a
  relay that stops, and `abandon_after`, leave it to its runner. Each
  window allows at most `MAX_REOPENS` (8) reopens and at most the service's window limit (`minutes * 60`) in total
  granted seconds; each grant is `min(seconds, limit - already granted)` and is charged in full when granted,
  independent of how long the view stays open. `reopen()` returns `False` once either bound is exhausted, the window
  is not `saving`, or the service is shutting down; call `window.saving()` again once the confirmation finishes. Pass
  a `lock` to `Windows` if a keeper uses the same profile, and `windows.close_key(key)` closes every window of an
  account you remove.

A runner can be a plain function too (it runs in a thread and should watch `window.cancelled`), or a command:
`signin_window.child.run_child(window, argv)` runs it on the window's display and follows its progress lines
(`SIGNIN {"state": "waiting"}` ... `SIGNIN {"state": "signed_in", ...}`), which suits sign-in code that is
synchronous or someone else's.

For a child that keeps its own profile, use `run_child(window, argv, kept=True)`.
The child calls `signin_window.child.begin_saving()` before publication: this
blocks until the parent revokes remote control. After saving and confirmed
browser cleanup, it emits `emit(state="connected")` and exits 0. Both are
required; a `signed_in` payload is refused in this mode. No session crosses the
pipe. Set `stop_seconds` (default 5) to allow the child to restore its profile
after cancellation; set the host's save budget to cover its publication and
cleanup. The optional [LinkedIn prototype](examples/linkedin/README.md) uses
this boundary with upstream's existing display, profile lease and cookie format.

`Windows` options: `slots` (windows at a time, each with its own display), `minutes` (time limit), `xvfb` and
`x11vnc` (binaries) or opt-in `xvnc` (replaces both with a single loopback-only `Xvnc` server), `lock` and `lock_wait`, `display_base` and `vnc_base` (window *n* uses display
`display_base + n` and VNC port `vnc_base + n` on loopback). `build_app` options: `start_params(body)` turns a start
request into the window's `params` (raise `ValueError` to refuse it; a `"key"` param makes a newer window for the
same key cancel the older and take over its slot), `title` for the plain view page, and `routes` of your own behind the bearer.

Set `abandon_after=120` (seconds) when a relay with its `lifespan()` follows every window: a `starting` or
`waiting` window that nobody has asked for or watched for that long ends `cancelled` with the error `abandoned`, so
a server that crashed, or never got the reply that named its window, does not hold a slot until the time limit. A
window that signed in is never abandoned, whether it is `saving` or reopened for another confirmation. Choose a time
longer than your relay hooks take. A relay that shuts down normally closes the other open windows itself, at once.
Without the lifespan, only the page's own requests follow a
window: someone who signs in and closes the page loses the sign-in (the relay logs a warning).

The service's API (`build_app`): `POST /logins`, `GET /logins/{id}`, `POST /logins/{id}/result` (the session, once),
`DELETE /logins/{id}`, `WS /logins/{id}/vnc?t=` (the live view, with the window's view token), `GET /view/{id}?t=`
(a plain page showing the window, for someone on the service's own network), `GET /novnc/...` and `GET /health`.
Shutting the service down closes its windows. `LoginClient.request(method, path)` calls a route of your own on it.

## The relay, in your server

```python
import contextlib
from starlette.applications import Starlette

from signin_window.client import LoginClient
from signin_window.page import PageText
from signin_window.relay import AttemptContext, Relay


def store(link, session):
    # Acquire your account lock and check link.context.target against the current
    # revision/barrier atomically with writing the session, so a retired link that
    # finishes saving after a disconnect or newer sign-in cannot overwrite newer state.
    if not publish_if_revision_matches(link.key, link.context.target, session["cookies"]):
        return "cancelled"
    return "connected"


relay = Relay(
    LoginClient("http://login:8080", TOKEN),
    "https://mcp.example.com/connect",
    text=PageText(service="Example", secure_host=r"(^|\.)example\.com$"),
    on_signed_in=store,
)


@contextlib.asynccontextmanager
async def lifespan(_app):
    async with relay.lifespan():
        yield


app = Starlette(routes=[*relay.routes("/connect")], lifespan=lifespan)

# Allocate a fresh revision under your publication lock and commit it only if create() succeeds.
with account_lock(account_id):
    next_rev = next_revision(account_id)
    link = relay.create(account_id, context=AttemptContext(owner=account_id, target=next_rev))
    commit_revision(account_id, next_rev)
return {"url": link.url, "expires_at": link.expires_at}
```

A link works for `link_ttl` (20 minutes) and one successful sign-in, up to `max_starts` windows (a reload or "try
again" opens a new one; a try the login service refuses as busy does not count); a newer link for the same key replaces it, and each key gets `links_per_hour` links. Its id
has 192 random bits; requests for ids that do not exist are counted per client address (from `X-Forwarded-For`, or
your `client_address`) and slowed long before guessing could matter, without ever locking a real link out.

Hooks run one at a time, in a worker thread:

- `on_signed_in(link, session) -> state`: check the session and store it for `link.key`. Return `"connected"`, or a
  state of your own the page has a message for (`"wrong_account"`, say). Anything else, or an exception, is
  `"failed"`.
- `on_ended(link, window_state) -> state`: the window ended without a hand-over. By default its state is kept when
  the page has a message for it (a kept session's `"connected"`), else `"failed"`.

- `before_start(link) -> state | None`: runs before each window opens. Return None to go on, or a state of your own
  to refuse (an invite code the person has not entered yet, say); it may add to `link.params`.

`link.show(name=...)` adds public fields to the link's state, which the page's messages can use (`{name}`).

If the login service reopens a `saving` window (`Window.reopen(seconds)`), the relay keeps the window's view token
for the life of the window so the reopened `waiting` window can be bridged again without re-issuing the token
(bridging still requires `waiting` and the token; the token is cleared on close, replace, expiry and completion and
never appears in public state, a page, a log line or a `repr`), and exposes `reopened: true` in `Link.public()` while
`waiting` so the page can show `PageText.reopened`. In every other respect a reopened window behaves like any
`waiting` window: closing, replacing, cancelling or restarting it cancels the window and discards the runner's work
in progress. A relay that stops is the exception: it leaves the window to its runner. Upgrade the relay before any runner calls `Window.reopen()`, because an older relay drops the view token
on `saving` and cannot show a reopened window.

`PageText` holds everything the page says (`{service}` and `{label}` work in all of it): `service`, `title`,
`help_html`, `intro_html`, `button`, `secure_host` (a host it matches gets a padlock), `starting`, `waiting`, `reopened`, `saving`, `outcomes` (state ->
message; `with_outcomes(...)` adds your own) and `script_extra` (it may define `window.signinBeforeStart`, an async
function that must return true before a window opens, for an invite code the person enters first, say).
`auto_start=True` opens the window as the page loads, without the intro and its button (a reloaded `reconnect` page
still resumes its attempt). Use it only for a link the host has bound to the signed-in person who just asked for it;
a link handed to someone keeps the intro, which tells them whose account it connects.

Pass `PageText(identity=PageIdentity("Example", "1.2.3", "abcdef1234567890"))`
to `Relay(text=...)` to show the host application's build on sign-in, expired
and unavailable pages. Import `PageIdentity` from `signin_window.connections`.
The optional `build_app(..., identity=...)` uses the same contract for its direct
viewer shell. Connections and sign-in footers show the service, version and
compact revision in a native disclosure control. Open it with the keyboard or a
tap to select the full source revision. The application supplies all metadata;
noVNC files and the provider's sign-in content are unchanged. Omitting identity
preserves existing output; blank values display as `unknown`, `dev`, `unknown`.
`BrowserAuth(..., identity=...)` also forwards the host identity to its local
confirmation, refusal, sign-in failure and signed-out pages. The optional
`delegation.register_routes(mcp, manager, identity=...)` stamps its local consent,
status and failure pages, preserving its strict policy with an unstyled semantic
footer. Provider-hosted pages remain the provider's content.

The relay talks to the login service through `LoginClient`; any object with the same methods (`Backend`) works,
for a login service of another shape.

### Fenced link lifecycle (`reserve`, `replace`, `drain_and_purge`, `snapshot`)

Applications that coordinate sign-in replacement, disconnect teardown, and live status pages can use the built-in
lifecycle methods on `Relay` instead of subclassing it or touching private state:

- `relay.reserve(key, count=1) -> SlotReservation`: atomically reserves capacity and hourly quota before teardown; use
  as a context manager (or call `release()`) so exceptions and cancellations never leak slots or quota. Pass the handle
  to `create(..., reservation=res)` or `replace(..., reservation=res)`.
- `relay.replace(key, spec, *, replace_id=None, completed_states=("connected",), known_completed=None, on_commit=None) -> ReplaceResult`:
  marks `key` draining and transiently fences candidate links against new starts and viewer access while draining
  (`saving` and newly completed links stay open, so their state routes stay reachable; links whose requested
  teardown is still in flight are marked `closed`), validates an optional `replace_id`
  fence without tearing down newer links, preserves `saving` and newly completed links across drain (passing
  `known_completed` restricts which already-idle completed links of `key` are treated as already observed), creates the
  replacement link from `LinkSpec`, and runs `on_commit(link)` (rolling back the new link and its hourly quota if
  `on_commit` raises).
- `relay.drain_and_purge(key, *, predicate=None, before_purge=None, force=False) -> DrainResult`: transiently fences
  every matching link for `key` while draining (a hand-over in progress is not interrupted), runs `before_purge()`, and purges finished links from active
  and retired tracking while guarding against concurrent retirement re-insertion. `saving` links are always preserved;
  with `force=False`, other still-open links are reported in `still_open` and marked `closed`, while `force=True` force-closes and purges non-`saving` open
  links and revokes their view tokens.
- `relay.snapshot(key) -> KeySnapshot` and `relay.is_draining(key) -> bool`: return point-in-time active, retired, and
  draining state without acquiring any `link.lock`, so status reads never block on a slow `backend.close()`.

## Security

- The login service never faces the internet: put it on a private network with your server. Every route but
  `/health`, noVNC's files and the person's own view needs its bearer (32+ characters); a window's live view needs
  that window's view token, which only the caller that started it gets, and it is open only while the sign-in page
  is shown (`waiting`). The VNC server listens on loopback without a password; the service's WebSocket bridge is
  the only way in.
- A link's id is its credential. Pages are `no-store`, `no-referrer`, not framable, with a strict
  Content-Security-Policy; nothing in the link's state or page is ever the session.
- Keep the window on the site: `signin_window.hosts` checks every request against the site's hosts and makes every
  other host unresolvable for the browser, so neither a link on the page nor a redirect turns the window into a
  general browser. Lock the browser itself down too ("Locking the browser down"): no address bar, no Chromium pages,
  no local files.
- A hand-over session leaves the login service once, to your server's hook, and is dropped if nobody takes it.
  `LoginClient` names each hand-over with a random receipt: if the reply is lost, the relay asks
  again with the same receipt and gets the same session, for up to 30 seconds. No other request does.
- Passkeys do not work in a remote window (they need the person's own device nearby): people sign in with a
  password and a code, and Chromium never offers to keep the password (`POLICY`).

Report vulnerabilities privately ([SECURITY.md](SECURITY.md)).

## Development

```sh
make bootstrap   # uv sync --locked
make check       # lint, format, tests
uv sync --group browser
uv run playwright install --with-deps chromium webkit
uv run pytest tests/test_paste_dom.py tests/test_mobile_dom.py tests/test_paste_touch.py
NOVNC_DIR=/opt/novnc uv run --group browser python scripts/e2e.py   # with Xvfb and x11vnc installed
sudo .venv/bin/python -m signin_window.browser install-policy && uv run --group browser python scripts/browser_check.py
```

`scripts/e2e.py` runs the whole path with real browsers and a stand-in site: a link, its live view, paste, a
mobile typing, password/code paste, editing keys, hand-over and closing the page; CI runs it on every change.

On a phone, tap the field in the remote page, then tap **Paste** directly (reads the clipboard only when pressed) or
**Keyboard** to type into the selected remote field. **Done** dismisses the keyboard without submitting the remote
form. The native editor stays out of the page layout and clears after each edit and when the viewer loses focus or
disconnects. Use the site's own buttons to continue. On desktop browsers with a fine pointer, the remote display
aspect-fits within the viewport (capped at 1:1 native pixels, centered) and the mobile toolbar stays hidden unless
paste feedback is shown. On phones, the viewer fits to available width and preserves its scale when the software
keyboard opens. **Zoom** enlarges the view; a one-finger drag pans locally when the view overflows (and reaches the
remote page when it fits), while two fingers scroll the remote page.
The header's **?** keeps the application's sign-in guidance available, optional inline `PageText.notice` surfaces
short site caveats, and **↻** (or the layout-mismatch switcher when changing devices) restarts cleanly when starts
remain.
The native editor supports printable ASCII text. It rejects an entire edit containing other characters with
visible feedback because the virtual display can drop their keysyms; it never sends just the supported characters.
The warning remains while typing continues. Hide and reopen the keyboard to clear it before retrying the field.
The browser tests check focus and input transport; opening the operating system keyboard still needs a
physical-device check.

## License

MIT


### Shared authentication mechanics

The optional `signin_window.automation.google.GoogleIdentityDriver` supplies a
bounded Google sign-in flow through injected browser and secret-filler contracts.
Configure its exact controls, observations, allowed origins and callback check;
provide a narrowly scoped credential backend explicitly. It reports actions it
actually observed. A completed identity callback never proves application access.

`automation.secret_filler.OpSecretFiller` is an optional 1Password adapter. It
checks the top-level origin before and after resolving each field and binds
application to an exact frame/document. `automation.secrets.OpSecretReader` uses
only the identity supplied by its caller; a failed read never obtains a different
identity. Without an explicit token it uses the environment's: a 1Password
Connect server (`OP_CONNECT_HOST` and `OP_CONNECT_TOKEN`, which `op` prefers)
or else `OP_SERVICE_ACCOUNT_TOKEN`, and passes `op` only that identity. No human window API imports these modules or reads credentials.

For a maintenance process that owns a persistent Chromium profile, install
`signin-window[chromium]` and run `patchright install --with-deps chromium`.
`automation.runtime.virtual_display()` allocates an isolated Xvfb display.
While holding the application's durable profile lease, use
`automation.runtime.open_browser(profile, display=display)` for the browser's
lifetime. Its facade supplies origin-bound fills, observations and native X11
input. It preserves the profile, refuses foreign owners and uses a pidfd to bind
shutdown to the exact browser it launched. An application still owns network
allowlists, identity checks, holds, budgets, publication and scheduling.

Human runners that create their own context can use
`signin_window.browser.browser_environment(window.env())` to pass only browser
runtime settings to Chromium. Operator tokens, planner credentials and ambient
proxy variables are excluded. An authorized maintenance runner can also reuse
`automation.runtime.close_owned_browser` after capturing its own process; it
never guesses ownership or deletes a profile.

### Supported maintenance integration APIs

Applications use `sessions.AttemptBudget`, `sessions.WarmFirst`, the public
`leases` and `state` functions, and the optional `automation` modules. Names
starting with an underscore are implementation details. Consumers should test
against an installed release rather than importing those details.

`automation.maintenance.MaintenanceStateStore` supplies atomic holds,
compare-and-clear, escalating cooldown persistence and publication watermarks.
Supply your existing state/hold/cooldown models, allowed keys, cooldown durations
and error type. The application's schema and policy remain authoritative; loading
an existing file never rewrites it or resets attempts or holds.

`automation.secrets.CredentialReader` has two members: a side-effect-free
`available: bool` property and `read_field(reference, *, field) -> str`, where
`field` is `username`, `password` or `totp`. References are opaque to the generic
layer. `automation.secret_filler.CredentialFiller(reader=...)` delivers fields
just in time and checks the allowed origin both before and after resolution.
Backend errors are redacted and never trigger a fallback to another identity.
`OpCredentialReader` and `OpSecretFiller` retain the 1Password implementation.

`configured_credential_filler("example_backend:create_reader")` loads an explicit
zero-argument factory returning that interface. Treat the module as trusted
operator-installed code; keep its credentials in runtime configuration. An empty
factory retains the existing 1Password default. Imports and availability checks
must not read a credential or contact a provider. Custom backends own field
mapping, secret-store authentication, and generated TOTP values.

Advanced challenge integrations may use the supported
`automation.hcaptcha.ChallengeActionBoundary`, `HCaptchaOutcomeObserver` and
`hcaptcha_instruction` seams. Applications still supply the planner and decide
whether the resulting session or content is acceptable.

## Connection page helpers

`signin_window.connections.page(title, body, intro="", refresh=False,`
`login_url="/connections/login", identity=None)` renders a
responsive connection screen with keyboard focus styles and light/dark colors.
`title` and `intro` are plain text; `body` is trusted application HTML. Escape all
account and request values before interpolating them. Applications still own
forms, CSRF checks, account mapping and connection authority. Supply the fixed
application login URL explicitly when using a base prefix or a different login
route; recovery links use this URL even on nested pages.

Pass the frozen `PageIdentity(service, version, source_revision)` from
`signin_window.connections` as `identity` to show a compact, selectable build
footer: `Example v1.2.3 · abcdef123456`. The application supplies its own version
and full source revision; the renderer never substitutes its package version.
The full revision remains in the footer's title and `data-source-revision`.
Empty service, version and revision values display as `unknown`, `dev` and
`unknown`, respectively. Omitting identity leaves existing pages unchanged.

Use `disconnect_confirmation(form, service, effect)` to put an existing form
behind an expandable explanation, and `timestamp(value, label="Last checked")`
for readable UTC times. These helpers do not perform or authorize actions.

### Navigation between sibling applications

A deployment with several applications on separate origins can give every page
the same top bar and an app switcher. Describe the applications once, as JSON
the deployment supplies to each of them, and filter it for the signed-in visitor:

```python
from signin_window.connections import SuiteDirectory, page

directory = SuiteDirectory.from_json(os.environ["EXAMPLE_SUITE"])  # validate once at startup
# {"name": "Example", "apps": [
#   {"label": "Shop", "url": "https://shop.example.com/connections/", "section": "Accounts",
#    "description": "Orders and basket", "groups": ["shop-users"]},
#   {"label": "Ledger", "url": "https://ledger.example.com/", "groups": ["ledger-users"]}]}

person = auth.identity(request)
suite = directory.suite(groups=person["groups"], current="https://shop.example.com", account=person["name"])
html = page("Shop accounts", body, suite=suite)
```

With the optional identity integration there is nothing to wire: `BrowserAuth`
reads the same JSON from `SIGNIN_WINDOW_SUITE_FILE` (a regular file inside a
mounted directory, reloaded automatically whenever its inode, mtime or size
changes while retaining the last valid directory on error) or falls back to the
`SIGNIN_WINDOW_SUITE` environment variable (or takes `BrowserAuth(..., suite=directory)`).
Applications that do not use `BrowserAuth` can call `SuiteSource.from_environment()`
for the same live-reloading behaviour. `auth.suite(request)` returns the
visitor's links, or `None` when no directory is configured or nobody is signed
in. A malformed file or variable is logged and ignored; it never blocks sign-in.

```python
html = page("Shop accounts", body, suite=auth.suite(request))
```

The directory may also name one address for visitors to copy into another
program, for example an assistant: add a top-level
`"endpoint": {"title": "Use with your assistant", "url": "https://tools.example.com/all", "help": "..."}`
and set `"endpoint": true` on the applications whose pages should offer it. It
renders as one collapsed row with a copy button below the page content. The row
uses the element id `connection-suite-endpoint`; application markup must not reuse it.
A copy button may carry `data-copied="..."` to set its confirmation text.

An entry appears when the visitor holds any of its `groups`; an entry without
`groups` appears for every signed-in visitor, and the entry on the `current`
origin is always present and marked. Links must be clean `https://` URLs. The
switcher is navigation only: showing a link grants nothing and hiding one
protects nothing. Every destination still authenticates and authorizes its own
visitors. Without `suite`, pages keep the bar and heading but have no links.

Pages follow the visitor's light or dark preference. Application markup can use
the shared custom properties (`--bg`, `--surface`, `--surface-2`, `--text`,
`--muted`, `--line`, `--line-strong`, `--accent`, `--accent-soft`, `--radius`,
`--shadow`, and `--ok`/`--warn`/`--bad`/`--info` with their `-bg` and `-border`
variants) so its own components match in both.

The stylesheet also carries a small component kit for application markup, so
pages across a deployment share one vocabulary:

| Markup | Use |
| --- | --- |
| `<article>` / `<section class="panel">` | A card. Add `hero` to one card per page for the primary status. |
| `<div class="card-head">` | A heading with a trailing badge or button on one row. |
| `badge(text, tone)` / `<span class="badge ok">` | Status pill; tones `ok`, `warn`, `bad`, `info`, or none. |
| `<div class="actions">` | A row of forms and buttons. Buttons: default, `secondary`, `quiet`, `danger`. |
| `<dl class="facts">` | Label and value pairs about an account. |
| `<ul class="rows">` with `<div class="who">` and `<span class="avatar">` | People or accounts, each with a trailing badge or action. |
| `<ol class="steps">` | Numbered instructions. |
| `<div class="callout info">` | A note; same tones as badges. |
| `<div class="grid-2">` | Two cards side by side, stacking on narrow screens. |

`examples/connection_kit.py` renders every component with invented data.

For optional pause and activity controls, use a separate private root for each
application and authenticated owner:

```python
from pathlib import Path
from signin_window.connection_state import ConnectionActivity, ConnectionControls
from signin_window.connections import controls_panel

controls = ConnectionControls(Path("/private/example-owner/example-app"))
# The application's authenticated, CSRF-protected pause action calls this.
controls.set_paused(False)  # True pauses; neither action disconnects OAuth.
# Every worker checks just before starting, and again before sensitive effects.
controls.require_active()  # raises ConnectionPaused; unreadable state fails closed
controls.record_activity(ConnectionActivity("Prepared a draft", url="https://app.example/drafts/42"))
# Add the returned panel to page(..., body=...) only when opting into controls.
panel = controls_panel(controls.snapshot(), granted_scopes=["drafts:write"], pause_form=trusted_pause_form)
```

`ConnectionControls` uses process-safe locks and atomic private writes, keeps at
most 20 activity entries by default (configurable from 1 to 40), and preserves
pause across restarts and activity updates. Missing state starts unpaused; this
is not a connection or entitlement check. Applications still verify consent,
owner identity and authorization before every run. Keep tokens, raw requests and
private content out of activity summaries. Scopes come from the application's
current grant; the helper does not infer them. `controls_panel` escapes all
scope/activity text and allows only root-relative or HTTPS result links; only
`pause_form` is trusted markup. Applications own its action, CSRF and stale-form
checks. Existing pages have no new controls unless they use this helper.

With `refresh=True`, a fixed script fetches the current HTML page while work is
in progress. It preserves focus and defers updates around edited controls, open
confirmations and text selections. Network or authentication failures expose a
recovery link. If the host build identity changes (including its presence), polling
stops before any content replacement and offers a reload link, retaining the
loaded shell, footer and any unsent form changes. A response without the
Connections content is retried like a failed refresh, never treated as a new
build. Without JavaScript, the page
offers a manual refresh link. The
script never submits a form or starts a sign-in. An explicit
`<button type="button" data-copy-code="code-id">Copy code</button>` copies the
text of that code element on click, with a manual-selection fallback.

The OIDC middleware's default CSP permits only this script's exact hash.
Applications with their own CSP must include `SCRIPT_SOURCE` from this module in
`script-src`; neither `unsafe-inline` nor `unsafe-eval` is needed for scripts.

## Optional browser identity

`pip install 'signin-window[oidc]'` adds a provider-neutral Authlib integration for
Starlette applications. The window and relay still need only the core package.
This integration can also protect native pairing and device-code pages without
opening a remote browser. Hosted browser session storage requires a POSIX host
with private file permissions; it is independent of an application's local stdio
support on other operating systems.

```python
from pathlib import Path

from signin_window.oidc import BrowserAuth, OIDCConfig
from starlette.applications import Starlette

auth = BrowserAuth(
    OIDCConfig(
        issuer="https://identity.example.com",
        client_id="example-connections",
        public_url="https://connections.example.com",
        state_dir=Path("/private/browser-sessions"),
        cookie_name="__Host-example-connections",
        required_group="example-users",
        claim_names=("account_alias",),
    )
)
app = auth.middleware(Starlette(routes=auth.routes()))
```

Register exactly `<public_url>/connections/callback` with the provider and add
your application's home/status/start/disconnect routes. Configure `client_secret`
from protected runtime configuration for a confidential client; omitting it uses
public-client PKCE. Every exchange also validates state, nonce, issuer, audience
and expiry. Callbacks are single-use even across application workers.

`auth.identity(request)` returns `None` or a verified dictionary containing
`issuer`, `sub`, `name`, `label`, `groups`, `claims` and `expires`. `label` uses
`OIDCConfig.label_claim` (default `display_name`), falling back to `name`, then
`None`. Labels strip control characters and are bounded to 100 characters;
the `Your account` placeholder is never a label. Labels are display-only and
must never establish ownership or match accounts. Only explicitly selected
custom claims are retained. Map that identity to an existing account in your
application; groups alone do not confer ownership. Neither browser input nor a
forwarded header establishes a connection owner. Supply that policy through
`Relay(authorize=...)`, protecting every route and the live viewer.

For an anonymous HTML GET, return `auth.entry(request)` to start ordinary
authorization. A valid provider session can return immediately. After local
logout a browser-session marker keeps automatic entry on a signed-out page
until the user chooses Sign in again. Use a distinct cookie name per app.
Reserve the plain login link for deliberate sign-in. Keep permission errors,
API requests and form submissions out of this flow.

To resume a particular page, supply a narrow predicate such as
`BrowserAuth(..., return_path=lambda path: path in {"/coverage", "/?tab=library"})`
and pass the matching public path to `auth.entry(request, next=...)`.
Use only read-only destinations and exclude private query data. Unapproved
paths fall back to home. The application still checks access on arrival.

An optional `BrowserAuth(..., on_group_refused=callback)` receives only the
verified issuer, subject, groups and configured custom claims when an unexpired
identity lacks the required group. It runs before that login is refused, allowing
an application to mark an existing person inactive. It never authorizes the
person, creates an account or runs for invalid protocol claims. The callback
must retain the application's pinned identity check and may raise to fail closed.

`on_sign_in=callback` receives the newly verified identity fields after a
successful callback, including its `label` and selected custom `claims`, before
the browser session is saved. It may record re-admission after group membership
is restored. Only this callback proves a new sign-in; reading an older browser
cookie must never reactivate an inactive person. Neither callback receives
provider tokens. A callback exception refuses the sign-in.

The browser holds an opaque Secure/HttpOnly/SameSite cookie with no Domain
attribute. Private server-side sessions default to 12 hours (`OIDCConfig.session_max_age`,
configurable between 60 seconds and 24 hours) and `BrowserAuth.routes()` exposes
`POST /connections/backchannel-logout` (OIDC Back-Channel Logout 1.0) to revoke
a subject's sessions immediately when the identity provider signals logout or
access removal. Provider tokens are discarded after callback verification. Sign-out is an exact-origin
POST and ends this local browser session; it does not revoke provider credentials
or agent permissions. It answers with a signed-out page rather than the connections
home, so a host that sends signed-out visitors straight to sign-in does not sign
them back in through the provider's own session. Use separate origins for applications with different trust
boundaries; cookie names and URL paths do not provide browser-origin isolation.

Starting a sign-in never ends the current one. `/connections/login` keeps a
verified session while the provider round trip is pending and replaces it only
after a successful callback, so an abandoned, cancelled or unconfirmed attempt
(or a cross-site link to that page) leaves the person signed in. A callback whose
provider identity is refused, for example after losing the required group, ends
the session. An attempt must complete within ten minutes. To switch to another
account, sign out first: a cancelled attempt to sign in as someone else leaves
the previous person signed in until that session ends.

For account replacement, `/connections/login?reauth=1` requests fresh provider
authentication. A successful, verified fresh `auth_time` produces a server-owned
`reauthenticated_at` value in the identity. An ordinary sign-in whose verified
`auth_time` is at most `RECENT_AUTHENTICATION_SECONDS` (300) old sets it to that
`auth_time`, so a person who has just authenticated is not asked again; an older
provider session, or a missing or future `auth_time`, leaves it unset. Applications decide how recently that
must have occurred before a sensitive action:

```python
async def start(request):
    if auth.identity(request) is None or not auth.origin_ok(request):
        return auth.refused(request)
    if confirm := auth.require_fresh(request, max_age=300, action="connect an account"):
        return confirm
    ...
```

`auth.fresh(request, max_age)` reports whether the confirmation is recent enough.
`auth.require_fresh(...)` returns `None` or a "Confirm it's you" page whose link
starts step-up; after confirming, the person returns to `next` (default: the
connections home) and repeats the action. `auth.step_up_url(next)` gives the same
link for a page that offers it before the action. Start step-up only by
navigation: never redirect a submitted form into `/connections/login`. The
Connections policy's `form-action 'self'` applies to every redirect after a
submission, so browsers cancel the hop to the provider. `auth.refused(request)`
answers a POST without a verified session (401, with a sign-in link) or from
another origin (403) with an explanation instead of an empty error; it never
redirects, for the same reason. Safe `next` destinations are the
connections home or a local `/connect/<id>` attempt, including a configured base
path. Test-only loopback HTTP must be explicitly enabled in `OIDCConfig`; it uses
a different cookie name.

Connections responses receive a restrictive default Content Security Policy and
the other `PAGE_HEADERS`; pages from `require_fresh` and `refused` carry them
even when served outside the middleware.
An application redirecting a submitted form to its native provider may supply its
own complete policy, allowing only that fixed provider origin in `form-action`.
The middleware preserves that policy without appending a conflicting second one;
it still supplies no-store and the other browser safety headers. Never derive a
policy from browser input.

Applications retain credential publication, provider-account verification and
durable disconnect controls. Keep those controls independent of browser sessions
and check them in actual credential writers and maintenance workers, including
after restart or removal of the browser UI configuration.


## Optional delegated OAuth grants

`pip install 'signin-window[delegation]'` adds `signin_window.delegation`, a
confidential-client, owner-scoped grant manager independent of browser identity
sessions. Applications select the owner from a trusted identity; a model,
message, URL parameter or forwarded header must never select that owner.

```python
from pathlib import Path
from signin_window.delegation import OAuthConfig, OAuthManager, load_client_key

manager = OAuthManager(
    OAuthConfig(
        issuer="https://identity.example.com",
        client_id="example-assistant",
        client_secret="",  # private_key_jwt uses the existing private key instead
        client_private_key=load_client_key(Path("/private/client")),
        resource="https://tools.example.com/assistant/mcp",
        redirect_uri="https://assistant.example.com/oauth/callback",
        public_base_url="https://assistant.example.com",
        scope="assistant:use",
        store_key=encryption_key,  # application-provisioned 32 bytes; never publish
        owner_header="X-Example-Person",
        cookie_name="__Secure-example-assistant-oauth",
    ),
    Path("/private/grants"),
)
```

Provision a client key once with `create_client_key(directory)`: it writes an
owned 0600 RSA private key in an owned 0700 directory and returns only its public
JWK for provider enrollment. It refuses an existing key. `load_client_key` reads
an already provisioned key and fails if missing; never call provisioning as a
normal deployment hook or automatically re-enroll a revoked client.
`public_client_jwk(private_key)` returns only public fields and a stable
thumbprint `kid`. Alternatively, configure `client_secret` without a private key
for providers using `client_secret_basic`. Private-key assertions use the
configured issuer as their audience and a fresh `jti` for each exchange, refresh
and revocation; register that issuer audience with the provider.
Discovery endpoints must share the
configured HTTPS issuer origin; transport ignores proxy environment settings
and never follows redirects. All token and revocation requests authenticate the
client. Code grants use S256 PKCE, nonce and single-use browser-bound state.

`connection_url(owner)` makes a ten-minute reconnect ticket. `open_browser`,
`browser_action` and `finish_callback` implement the hosted flow; safe GET link
previews do not consume a ticket, and a cookie-bound CSRF-checked POST claims it
once. `register_routes(server, manager)` supports servers exposing
`custom_route(path, methods=...)`; it registers `/oauth/connect/{ticket}`,
`/oauth/action` and `/oauth/callback`. Mount these routes at the configured public
base path. Register exactly `redirect_uri` with the provider. Default pages use
generic connection text; applications may supply their own page layer using the
same manager methods.

For an application whose owner is unknown before login,
`signin_window.direct.DirectOAuthManager` uses the same confidential client,
consent, grant store and refresh path. Set an explicit `callback_path` (for
example `/connections/callback`) matching `redirect_uri`. Configure an immutable
signed `owner_claim` and an application admission floor in `required_groups`.
`new_browser()` returns an opaque cookie and CSRF token; `authorize(cookie,
csrf)` starts consent, and `finish_direct_callback(cookie, parameters)` returns
a rotated authenticated cookie and owner session. The owner comes only from
signed claims plus the configured resource's owner proof. Forms never choose it.

`browser_session(cookie)` validates the saved generation and hard absolute
expiry without writing state. Authenticated `direct-browser` sessions default
to a 7-day sliding idle timeout (`browser_idle_lifetime`) and a 30-day hard
absolute cap (`browser_absolute_lifetime`) on `OAuthConfig`, while handshake
tokens (`direct-entry` and `direct-state`) keep the 10-minute `LIFETIME`. On
authenticated interactive routes (not zero-write endpoints), call
`touch_browser_session(cookie)` after verifying access; when it returns a
positive remaining lifetime in seconds, re-set the browser cookie with that
`Max-Age` (and use `config.browser_idle_lifetime` on the initial callback
cookie). `current_identity(owner)` rechecks current signed claims and resource
admission. Before a final local
control write, use `management_session(cookie, csrf)` as a context manager to
serialize the write with reconnect and disconnect; perform network admission
checks before entering and never call token/refresh methods while holding it.
`disconnect_browser(cookie, csrf)` commits revocation locally before attempting
provider revocation. Durable encrypted sequence barriers prevent an older
ownerless consent flow from installing after a disconnect. Applications own
HTTP routes, secure cookies, origin checks, scopes and channel controls.

A successful callback validates signed access and ID tokens, issuer, subject,
resource audience, scope, expiry and nonce, then proves the application owner
through an MCP `initialize` on the fixed resource. The resource must return that
owner in `owner_header` and must not create a server session. Existing subject
bindings cannot be replaced through reconnect. No userinfo or arbitrary provider
URL is accepted. The grant store is private application state, not browser state;
it encrypts tokens and capabilities with associated data binding owner, issuer,
client, resource, generation and status.

`connected(owner)` and `revision(owner)` are nonblocking committed-state reads.
Run blocking OAuth operations in a worker thread. `access_token(owner,
minimum_ttl=0)` refreshes under a per-owner process lock. It commits uncertainty
before sending a one-use refresh; a pre-dispatch connection failure
(`ConnectError` or `ConnectTimeout` before request bytes leave the client)
restores `connected` without advancing the generation and raises
`OAuthError("oauth_provider_unreachable")`, whereas any post-dispatch write/read
timeout, protocol or HTTP error, crash, or failed rotated-token write never
reuses the old token. An uncertain refresh requires reconnect and bumps the
generation when failure is observed. A successful refresh preserves it. Callers
must capture `revision` before work and recheck it before publishing a late
result; connection and application pause/access policy must also remain valid.
`disconnect(owner)` commits a durable disconnected generation before attempting
provider revocation. Provider failure cannot undo that local barrier. Fixed
`OAuthError.code` values contain no provider diagnostics or secrets. The store's
SQLite format retains version-one authenticated records for compatible extraction
from embedded implementations; applications own any migration and rollback.
