# Contributing

Thanks for helping. Issues and pull requests are welcome.

## Setup

```sh
git clone https://github.com/benjamin-di/signin-window
cd signin-window
make bootstrap   # uv sync --locked
make check       # lint, format, tests
```

The paste and mobile input browser tests need Playwright's Chromium and WebKit:

```sh
uv sync --group browser
uv run playwright install --with-deps chromium webkit
uv run pytest tests/test_paste_dom.py tests/test_mobile_dom.py tests/test_paste_touch.py
```

Documentation-only changes need `git diff --check` and link checks.
Run `python3 scripts/check_integrations.py` with the GitHub CLI signed in to check all three
integration links against GitHub's rendered headings. This network check runs separately from the test suite.

## Rules and architecture boundaries

The static boundaries below are enforced by [tests/test_safety.py](tests/test_safety.py); changing any of them is a
design change that must be argued in the pull request:

- **Human sign-in isolation.** In a human sign-in window, the person performs every step. The core human window and
  relay modules (`signin_window` outside optional `signin_window.automation`) never click, type or fill a page and
  never import `signin_window.automation`.
- **Optional automation is separate and explicit.** Optional browser-challenge and sign-in mechanics under
  `signin_window.automation` (installed via `signin-window[automation]` or `signin-window[chromium]`) have separate
  contracts, must receive their planner, credentials and site acceptance checks explicitly from the caller, and
  require synthetic browser evidence covering acceptance, stale-task rejection and bounded failure. Human APIs remain
  independent of them.
- **Strict network boundaries.** In the core package, only `client.py` opens network connections (to the login
  service); `service.py` binds and connects only to loopback (`127.0.0.1`) for its local VNC servers. Optional
  identity modules (`oidc.py` and `delegation.py`) are not required by core human window/relay imports: `oidc.py`
  talks only to the configured identity provider via Authlib, and `delegation.py` adds consented grant storage and
  talks only to the configured identity provider and resource for owner proof.
- **No silent persistence in the paste add-on.** `static/paste.js` logs and keeps nothing.
- **Application ownership.** Applications own identity-to-account mapping, account controls and API/tool
  authorization (see [PERMISSIONS.md](PERMISSIONS.md)).
- **No personal or deployment data.** Never commit personal data or deployment details in code, tests, fixtures,
  docs or commit messages: use `example.com` and invented values.
- **Semantic versioning.** The public API is defined by the [README](README.md) and [API reference](docs/reference.md) (`>=1,<2`). Keep changes
  compatible within a major version, and state any user-visible impact in the pull request.

[AGENTS.md](AGENTS.md) lists the same rules for coding agents.

## How changes land

Each release of this repository is exported from a private working repository as one `Release X.Y.Z` commit, so pull
requests are not merged directly here (the next release export would overwrite them). When a change fits, the
maintainer applies it upstream, credits you in the release notes and closes the pull request with a link to the
release that contains it. Issues are welcome; answers are best effort.
