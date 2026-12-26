# signin-window

**Let people sign in from their phone or laptop to a browser running on your server.**

A self-hosted Python library for [MCP](https://modelcontextprotocol.io) servers and headless apps.
Send a temporary link when a website needs a human. The person signs in and completes verification.
Your app checks the resulting session and can use it for the next request. No password or code needs to go into chat.

[Try the demo](#try-the-demo) · [Install](#install) · [Integration guide](#choose-an-integration) · [API reference](https://github.com/benjamin-di/signin-window/blob/main/docs/reference.md) · [Security](#security)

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
Press Ctrl+C to stop. [Setup, cancellation and troubleshooting](https://github.com/benjamin-di/signin-window/blob/main/examples/demo/README.md)

## Install

```sh
pip install 'signin-window>=1,<2'
```

Requires Python 3.11+. The package provides the window and relay APIs. The machine running the browser also
needs Linux, a browser, a virtual display and noVNC static files. The
[example image](https://github.com/benjamin-di/signin-window/blob/main/examples/minimal/Dockerfile)
uses Debian trixie, Playwright Chromium, Xvfb, x11vnc and noVNC 1.6.0.
Visitors only need a web browser.

## How it works

Imagine an assistant looking up a ticket. The booking site asks the passenger to sign in again.

1. **Your app creates a link.** The passenger opens it and chooses when to start. A link preview alone opens no browser.
2. **The passenger signs in.** The relay streams the server browser through noVNC. The person can tap, type or paste
   on a phone, use a desktop keyboard, or cancel. The human sign-in modules never fill or submit the form.
3. **Your app checks the result.** When saving starts, the live view closes. Your app verifies the account and decides
   whether to keep the session. The link page receives status updates without session data.

Use a provider's official API and OAuth flow when they cover your needs. A remote window helps when the site
requires an interactive browser on the server. Compared with setting up a general remote desktop, you get an
expiring link per attempt, viewer lifecycle management and callbacks for your application.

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

- [Google Photos MCP](https://github.com/benjamin-di/google-photos-mcp#signing-in-with-a-link) keeps the browser profile and lets the account owner manage connections.
- [Uber MCP](https://github.com/benjamin-di/uber-mcp-server#signing-in-with-a-link) hands the session to an application callback for verification.
- [HKTVmall MCP](https://github.com/benjamin-di/hktvmall-mcp-server) separates shared account use from the ability to manage sign-in.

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
