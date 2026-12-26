# Find your train seat

This example opens a real remote Chromium window inside your browser. The booking site,
passenger and ticket are fictional. No accounts, API keys or browser extension are required.

## Run locally

From the repository root, with Docker Compose and Linux containers available, run

```sh
docker compose up --build
```

Wait for the image build to finish, then open **[http://127.0.0.1:8765/](http://127.0.0.1:8765/)**
on the same computer. Use this exact address because the app checks the host and origin.
The first build downloads a browser, noVNC and system dependencies. Subsequent builds can reuse those layers.

1. Choose **Connect Daybreak**. The app creates a link for its single guest account.
2. Choose **Open sign-in window**. A Linux browser opens on an isolated virtual display.
3. Choose **Sign in as a guest** inside the viewer. The result should say **Coast Express · Seat 12A**.

Try the **×** control to cancel during sign-in. To see expiry, leave a newly created link unopened
at step 2 for two minutes, then reload it. Return to the home page for a new link.
Creating a link replaces any earlier attempt. Stop with Ctrl+C, then run `docker compose down` to remove the container.

[Desktop view](../../docs/desktop.png) · [Phone-sized view](../../docs/mobile.png) · [Walkthrough](../../docs/walkthrough.gif)

## How the example works

The [Starlette app](app.py) runs one `Windows` instance and a `Relay` in the same process.
`LocalBackend` connects them. The link page streams the virtual display through noVNC.
Playwright serves the [fictional site](provider.html) in memory and aborts other page requests.
The form submit sets a synthetic marker. The relay passes it to `accept`, which checks it, reports
the seat and discards the session. Only the result reaches the viewer.

This is a **single-user demo**. Leave the published port on loopback. Never enter real credentials or expose
this app to a network. Its fixed guest marker is only a test fixture. A real application must authenticate
users, check the provider account and permissions, and protect stored sessions.
See [permissions](../../PERMISSIONS.md), [browser restrictions](../../docs/reference.md#locking-the-browser-down)
and the [authenticated relay example](../authenticated.py).

## Troubleshooting

- **Page unavailable** — Check that Docker finished building and port 8765 is free.
- **Window busy** — Allow the previous browser a few seconds to shut down, then retry.
- **Expired link** — Start at the ticket desk again. Reloading an expired link cannot extend it.
- **Phone layout** — Use a touch-enabled narrow viewport on the same computer. The screenshots use
  Chromium's emulated phone viewport. Loopback on a separate phone points to the phone itself.

## Run without Docker on Linux

Install [the browser prerequisites](../../docs/reference.md#install) and use a disposable, single-user
environment. Set `NOVNC_DIR` to the noVNC directory containing `vnc.html`. From the repository root, run

```sh
uv sync --locked --group browser
uv run --frozen --group browser playwright install chromium
uv run --frozen --group browser uvicorn --app-dir examples/demo app:make_app --factory --host 127.0.0.1 --port 8765 --no-access-log --log-level warning
```

The [browser test](test_demo.py) runs its own local server and checks guest sign-in through the actual
viewer, cancellation, origin checks and expiry. Run it with the same browser prerequisites.

```sh
uv run --frozen --group browser pytest examples/demo/test_demo.py
```
