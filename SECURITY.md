# Security

Only the latest release is supported.

## Reporting a vulnerability

Please report security issues privately through GitHub's
[private vulnerability reporting](https://github.com/benjamin-di/signin-window/security/advisories/new) rather than
in a public issue.

In particular, please report anything that could:

- Let someone other than the authorized viewer (or capability-link holder) see or drive a sign-in window, or bypass
  `Relay(authorize=...)` or exact-`Origin` checks on authenticated routes and WebSockets.
- Reach the login service without its bearer token, or open a window's live view outside the `waiting` state or
  without its view token.
- Expose a view token, session payload or pasted input in public state, pages, logs, `repr`, or browser storage
  (including `static/paste.js`).
- Extract a session from a link or page, or replay a one-time hand-over session outside the receipt retry contract.
- Escape host confinement (`signin_window.hosts`) or browser hardening so a sign-in window can be used as a general
  browser.
- Violate the human/automation isolation boundary (causing human window or relay modules to import
  `signin_window.automation` or interact with a page), or bypass explicit planner, origin or credential bounds in
  optional automation modules.
- Bypass token, PKCE, callback, back-channel logout or owner-proof checks in optional `oidc` or `delegation` modules.

## Trust boundaries

A login service built with `signin-window` displays a real browser, signing in to someone's account, to the person
who holds an authorized link and hands or keeps the resulting session for the application. Understanding where the
library's boundary begins and ends is essential before deploying it:

- **Host and browser boundary:** Credentials entered into a remote sign-in window are handled by the browser running
  on your login host. That host, its browser profile and its operator are inside the credential trust boundary.
  Keeping passwords and one-time codes out of an AI assistant or MCP client does not hide them from the login host.
- **Network placement:** The login service is intended to run on a private network behind a bearer token, never
  exposed directly to the internet. Its VNC server listens on loopback (`127.0.0.1`) only; the service's WebSocket
  bridge is the sole path in.
- **Human windows vs. optional extras:** Core human window and relay APIs never click, type or fill a page and never
  import optional `automation`, `oidc` or `delegation` modules (enforced by
  [tests/test_safety.py](tests/test_safety.py)). Enabling a human sign-in link never enables automated interaction.
- **Application ownership:** `signin-window` does not manage an account directory or grant API/agent permissions.
  Applications own identity-to-account bindings, provider verification, entitlement checks and disconnect/revocation
  enforcement. See [PERMISSIONS.md](PERMISSIONS.md) and [README.md](README.md#security) for the full contract.
