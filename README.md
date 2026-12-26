# signin-window

**Human sign-in for AI agents and headless applications.**

When a website asks someone to sign in, send them a temporary link. They open your server's browser
from their phone or laptop and complete verification. Your app checks the session and can resume the task.
Passwords and codes stay out of chat. Only use a [server you trust](#security).

Self-hosted Python library · Works with [MCP](https://modelcontextprotocol.io) servers · No browser extension required

[Try the demo](#try-the-demo) · [Install](#install) · [Build your own integration](#build-your-own-integration) · [API reference](https://github.com/benjamin-di/signin-window/blob/main/docs/reference.md) · [Security](#security)

![A local app opens an expiring link, a person signs in to the fictional Daybreak site through a phone-sized viewer, and the app shows seat 12A](https://raw.githubusercontent.com/benjamin-di/signin-window/main/docs/walkthrough.gif)

[Desktop screenshot](https://github.com/benjamin-di/signin-window/blob/main/docs/desktop.png) · [Mobile screenshot](https://github.com/benjamin-di/signin-window/blob/main/docs/mobile.png) · [Demo source](https://github.com/benjamin-di/signin-window/blob/main/examples/demo/app.py)

## Try the demo

With Git and Docker Compose, run this on your computer. The first build downloads Chromium and its Linux dependencies.

```sh
git clone https://github.com/benjamin-di/signin-window.git
cd signin-window
docker compose up --build
```

Open [the local ticket desk](http://127.0.0.1:8765/). Choose **Connect Daybreak** → **Open sign-in window** →
**Sign in as a guest**. When the window closes, look for **Coast Express · Seat 12A**.

The demo uses a real Chromium window and a fictional site served entirely in memory.
It accepts no credentials and discards its sample session. The viewer is available only on this computer.
Press Ctrl+C to stop. [Change the seat in code](#build-your-own-integration) · [Setup, cancellation and troubleshooting](https://github.com/benjamin-di/signin-window/blob/main/examples/demo/README.md)

## Install

```sh
pip install 'signin-window>=1,<2'
```

Requires Python 3.11+. The package provides the window and relay APIs. The machine running the browser also
needs Linux, a browser, a virtual display and noVNC static files. The
[example image](https://github.com/benjamin-di/signin-window/blob/main/examples/minimal/Dockerfile)
uses Debian trixie, Playwright Chromium, Xvfb, x11vnc and noVNC 1.6.0.
Visitors only need a web browser.

## Build your own integration

Start with [the ticket demo](https://github.com/benjamin-di/signin-window/blob/main/examples/demo/README.md).
In [app.py](https://github.com/benjamin-di/signin-window/blob/main/examples/demo/app.py), find
`link.show(name="Seat 12A")` in `accept`. Change the seat to **7B**, stop the demo with Ctrl+C,
then run `docker compose up --build` again. Sign in as a guest. You should see **Coast Express · Seat 7B**.
Change it back to **12A** before running the browser test.

Where did that seat come from? The booking page never sees it. The app chooses what to show after it
checks the result. Follow these four excerpts in the same file.

### 1. Give the person a link

When the passenger chooses **Connect Daybreak**, the app creates a link for its one guest account.

```python
link = relay.create("guest")
```

The app redirects the passenger to `link.url`. A chat app can send the URL privately instead.
Opening the link shows a start page. A link preview alone cannot start a browser.

### 2. Open the intended site

**Open sign-in window** starts the app's `sign_in` function. It opens Chromium on a virtual display
and tells the viewer when the page is ready for the person.

```python
await page.goto(SITE + "/signin")
window.waiting("example.com")
```

The demo serves the fictional site in memory and blocks other requests. Changing the URL alone
won't connect a real site. For a real provider, use its supported sign-in flow and
[restrict browser navigation](https://github.com/benjamin-di/signin-window/blob/main/docs/reference.md#locking-the-browser-down).

### 3. Recognise completion

The guest button leads to a confirmation page. The app closes the live view before returning the result
to the relay. The person can cancel while the app waits.

```python
if page.url == SITE + "/confirm":
    window.saving()
    return {"cookies": await context.cookies(SITE)}
```

The URL is a cue to start checking. It cannot prove which account signed in.

### 4. Check the result and decide what to keep

The relay calls `accept` through `on_signed_in`. Only a matching fictional guest marker reaches these lines.

```python
link.show(name="Seat 12A")
return "connected"
```

The demo discards the session. A real app must verify the provider account, permissions and current
attempt before saving anything. Give the viewer only the information the person needs.

**Wiring it together.** In `make_app`, construct `LocalBackend` on the running event loop.
Mount the relay routes and keep both `windows.lifespan()` and `relay.lifespan()` active while serving.
[See the full setup](https://github.com/benjamin-di/signin-window/blob/main/examples/demo/app.py)
and [the browser test](https://github.com/benjamin-di/signin-window/blob/main/examples/demo/test_demo.py).

Use the provider's official API and OAuth flow when they cover your needs. If a site requires an
interactive server browser, signin-window adds expiring links, viewer access controls and application
callbacks to noVNC's remote display.

## Choose an integration

| Your application | Start here |
| --- | --- |
| Already runs the browser | [Embed the viewer](https://github.com/benjamin-di/signin-window/blob/main/docs/reference.md#embedded-human-viewing) with `Windows` and `LocalBackend`. The browser can keep its own profile. |
| Runs browsers in a separate private service | Connect the [login service](https://github.com/benjamin-di/signin-window/blob/main/docs/reference.md#the-login-service) to the [relay](https://github.com/benjamin-di/signin-window/blob/main/docs/reference.md#the-relay-in-your-server) with `LoginClient`. |
| Serves multiple people | [Bind attempts to signed-in users](https://github.com/benjamin-di/signin-window/blob/main/docs/reference.md#authenticated-sign-in-attempts) through your existing login or [optional OIDC](https://github.com/benjamin-di/signin-window/blob/main/docs/reference.md#optional-browser-identity). |

For example, this is the application side of an authenticated link. The host supplies a configured
`Relay` with an authorization hook and derives all three identifiers from trusted application state.

```python
from signin_window.relay import AttemptContext, Relay


def connect(relay: Relay, account: str, owner: str, revision: str) -> dict:
    link = relay.create(account, context=AttemptContext(owner=owner, target=revision))
    return {"url": link.url, "expires_at": link.expires_at}
```

[See the authorization hook](https://github.com/benjamin-di/signin-window/blob/main/examples/authenticated.py)
and [the complete local app](https://github.com/benjamin-di/signin-window/blob/main/examples/demo/app.py).
For shared apps, an assistant can instead link to a permanent connections page where the signed-in owner starts each attempt.

## Built with signin-window

Three related open-source projects from the same maintainer illustrate different designs.

- [Google Photos MCP](https://github.com/benjamin-di/google-photos-mcp/blob/main/docs/REFERENCE.md#signing-in-with-a-link) keeps the browser profile and lets the account owner manage connections.
- [Uber MCP](https://github.com/benjamin-di/uber-mcp-server/blob/main/docs/reference.md#signing-in-with-a-link) hands the session to an application callback for verification.
- [HKTVmall MCP](https://github.com/benjamin-di/hktvmall-mcp-server#hosting-several-people) separates shared account use from the ability to manage sign-in.

## Security

**Only sign in through a server you trust.** The remote browser runs there and receives what you type.
The operator controls that environment. Device-bound passkeys on your phone or laptop cannot be used in this window.

- In the default mode, anyone holding the link can use it. Keep it out of logs. Links expire after 20 minutes
  by default and allow one successful sign-in. For shared services, require host authentication on every viewer route.
- Serve the relay over HTTPS. Keep any separate login service private and VNC on loopback.
  [Restrict the browser](https://github.com/benjamin-di/signin-window/blob/main/docs/reference.md#locking-the-browser-down) to the intended site.
- Verify identity and the current attempt before storing a session. Connecting an account grants no agent permissions.
  [Permissions model](https://github.com/benjamin-di/signin-window/blob/main/PERMISSIONS.md) · [Report a vulnerability privately](https://github.com/benjamin-di/signin-window/blob/main/SECURITY.md)

## Reference and development

The [full API reference](https://github.com/benjamin-di/signin-window/blob/main/docs/reference.md) is part of the
documented 1.x contract. The human sign-in flow works without any optional extras.

- [Session maintenance](https://github.com/benjamin-di/signin-window/blob/main/docs/reference.md#session-maintenance) · [Connection pages](https://github.com/benjamin-di/signin-window/blob/main/docs/reference.md#connection-page-helpers)
- [Delegated OAuth grants](https://github.com/benjamin-di/signin-window/blob/main/docs/reference.md#optional-delegated-oauth-grants) · [Optional automation](https://github.com/benjamin-di/signin-window/blob/main/docs/reference.md#optional-challenge-automation)
- [Development and tests](https://github.com/benjamin-di/signin-window/blob/main/docs/reference.md#development) · [Contributing](https://github.com/benjamin-di/signin-window/blob/main/CONTRIBUTING.md) · [Roadmap](https://github.com/benjamin-di/signin-window/blob/main/ROADMAP.md) · [Changelog](https://github.com/benjamin-di/signin-window/blob/main/CHANGELOG.md)

[MIT license](https://github.com/benjamin-di/signin-window/blob/main/LICENSE)
