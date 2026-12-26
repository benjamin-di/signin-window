# Working on signin-window

Instructions for contributors and coding agents. `AGENTS.md` is the only agent instruction file.

**This repository is public.** Never commit personal data or anything about a particular deployment: no names,
email addresses, accounts, host names, networks or infrastructure of where it runs, and no anecdotes about who used
it when. Tests and examples use `example.com` and invented values. This applies to code comments, docs, tests and
commit messages alike.

## Verify

`make bootstrap`, then `make check`: ruff, the format check and pytest. The paste add-on's browser test runs with
`uv sync --group browser`, `uv run playwright install --with-deps chromium webkit` and
`uv run pytest tests/test_paste_dom.py tests/test_mobile_dom.py tests/test_paste_touch.py` (CI runs
it in the `test` job after `make check`; the `e2e` job runs in the prebuilt `signin-window-e2e` image).
Documentation-only changes need `git diff --check` and link checks.

## Boundaries

- `tests/test_safety.py` is the boundary: human window/relay modules never import optional `automation`, and never
  click, type or fill a page. Optional automation has separate contracts and must receive its planner explicitly.
  Only `client.py` opens
  connections to the login service. Optional `oidc.py` uses Authlib for the configured
  identity provider only; optional `delegation.py` adds consented grant storage and
  requests only that provider and the configured resource for owner proof. Applications
  own identity-to-account mapping and all account controls. Human window/relay imports
  never require either identity extra. The VNC server
  listens on loopback; `static/paste.js` logs and keeps nothing.
  Changing any of these is a design change: argue it in the pull request.
- Session helpers share durable accounting and warm-first mechanics. Applications
  own site identity, entitlement, publication formats and maintenance policy.
  Automation changes require synthetic browser evidence for acceptance, stale
  task rejection and bounded failure; human APIs remain independent of them.
- The login service's live view is open only while a window is `waiting` and only with its view token; a link's
  live view only while its window is `waiting`. A runner may reopen a `saving` window (`Window.reopen`) up to
  `MAX_REOPENS` (8) times and up to the service's window limit (`minutes * 60`) in total granted seconds (charged in
  full when granted): it becomes an ordinary `waiting` window again with `reopened: true` and its new deadline, so
  closing, replacing, cancelling, restarting or expiring it behaves just like any `waiting` window and discards the
  runner's work in progress. The relay keeps the window's view token for the life of the window so a reopened window
  can be bridged without the service issuing the token twice; bridging still requires `waiting` and the token, and
  the token is cleared on close, replace, expiry and completion and never put in public state, a page, a log line or
  a `repr`. A session crosses from the service to the server once (`POST /logins/{id}/result`; only the receipt
  that took it can have it repeated, for `RECEIPT_TTL`) and is never part of a
  state, a page or a log line.
- `static/paste.js` is noVNC-version-sensitive (it imports `app/ui.js` and the keysym tables): test it against the
  noVNC release the README names.
- The public API is documented in `README.md` and `docs/reference.md`, and follows semantic versioning: applications pin `>=1,<2`. Only a
  major version may break it; say how in the release notes.
