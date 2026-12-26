# signin-window roadmap

`signin-window` aims to stay public, provider-neutral and composable with an application's existing authentication,
prioritizing reliable human sign-in completion, safe recovery and clear trust boundaries.
[PERMISSIONS.md](PERMISSIONS.md) defines the ownership split: this library is not an account directory, an agent
authorization service or a provider credential broker.

## Current capabilities

- **Human sign-in windows and relay:** Virtual displays (`Xvfb` + loopback VNC) or borrowed single-slot displays,
  noVNC live viewing with desktop paste and mobile keyboard/touch controls, host confinement, browser hardening,
  remote one-time HTTP hand-over (`LoginClient`) and embedded/kept-session integration (`LocalBackend` and
  child-process runners).
- **Lifecycle, reload and recovery primitives:** Bounded window lifespans without page polling, reload/reconnect
  presentation (`PageText(reconnect=True)`), explicit cancellation, a `saving` state that revokes viewer control
  while publication finishes, bounded `reopen` for multi-step flows, fenced link lifecycle helpers (`reserve`,
  `replace`, `drain_and_purge`, `snapshot`) and `on_window_release` cleanup callbacks.
- **Authenticated attempts and optional identity extras:** Host-supplied `Relay(authorize=...)` with private
  `AttemptContext` and exact-`Origin` enforcement, plus optional `signin-window[oidc]` (standard OIDC + PKCE,
  short-lived opaque server-side browser sessions and back-channel logout) and `signin-window[delegation]`
  (consented OAuth grant storage with owner proof). Core human window and relay APIs remain independent of both
  extras.
- **Session maintenance and optional bounded automation:** Reusable warm-first session accounting, atomic private
  state I/O, ordered session/attempt/profile leases (`signin_window.state`, `signin_window.leases`) and explicitly
  configured optional challenge/sign-in mechanics (`signin-window[automation]`, `signin-window[chromium]`) kept
  strictly isolated from human window/relay modules.

These are library capabilities documented in [the API reference](docs/reference.md), not a claim about any specific third-party
site or deployment. Consuming applications own provider identity verification, entitlement checks, publication
formats and deployment acceptance.

## Durable goals

1. **Reliable recovery at the application boundary.** Keep lifecycle, fencing and clean-shutdown contracts small and
   predictable so applications can preserve previously accepted sessions across reload, cancellation, wrong-account
   sign-in, publication failure, stale generations and process restart—without turning the library into a generic
   state database.
2. **Keep remote hand-over small and honest.** Remote one-time session transfer repeats a lost reply to the same
   receipt for 30 seconds; it is not a transactional queue, and a server that crashes after taking a session before
   storing it requires a new sign-in. Embedded/kept backends avoid transferring session payloads over HTTP
   altogether.
3. **Clear, runnable synthetic examples.** Maintain self-contained synthetic examples (starting with
   [`examples/demo/README.md`](examples/demo/README.md)) and honest integration guidance without coupling the core
   library to specific third-party providers.
4. **Desktop and mobile viewer ergonomics.** Continue improving noVNC paste, touch and keyboard transport across
   desktop and mobile browsers while keeping pasted input out of logs and persistent storage.
5. **Extract only proven shared primitives.** Add new library helpers only when multiple real integrations prove the
   same small, provider-neutral contract.

## Password managers and passkeys

A person's native browser can use its local password manager and passkeys. A remote browser running on a server does
not have access to the person's local browser extension or authenticator, and cross-device passkey proximity checks
are not solved by displaying a distant server's QR code. Applications should document supported sign-in methods
honestly and keep password/code paste out of logs and persistent storage.

Optional credential helpers remain explicitly configured, read-only and origin-bound, with no fallback to another
identity. Password or TOTP delivery is not passkey support.

## Out of scope

Custom WebAuthn bridges, passkey export, production virtual authenticators, unlocked personal-vault browser
extensions, a universal account directory or workflow/observability engine, and implicit login or CAPTCHA automation
remain outside the scope of this library.
