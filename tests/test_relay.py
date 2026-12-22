"""Sign-in links: open without a bearer but only with the link's id, single use and short-lived, one per key; the
window's end runs the consumer's hook, whose state the link takes; the session never leaves the hook."""

from __future__ import annotations

import asyncio
import contextlib
import threading
import time

import pytest
from starlette.applications import Starlette
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from signin_window import relay as relay_module
from signin_window.client import LocalBackend, LoginBusy, LoginUnavailable
from signin_window.connections import PageIdentity
from signin_window.page import PageText
from signin_window.relay import Link, LinkLimited, Relay
from signin_window.service import Windows

VNC_HTML = b"<!doctype html><html><head><script type=module>import UI from './app/ui.js';</script></head></html>"
SESSION = {"cookies": [{"name": "sid", "value": "s3cret-cookie"}]}


class FakeBackend:
    """The login service: every window waits for the person until a test ends it."""

    def __init__(self) -> None:
        self.started: list[tuple[str, dict]] = []
        self.closed: list[str] = []
        self.states: dict[str, dict] = {}
        self.results: dict[str, dict] = {}
        self.busy = False
        self.down = False

    def start(self, layout: str = "desktop", **params) -> dict:
        if self.down:
            raise LoginUnavailable("down")
        if self.busy:
            raise LoginBusy("busy")
        window_id = f"window-{len(self.started):010d}"
        self.started.append((layout, params))
        self.states[window_id] = {"state": "waiting", "host": "accounts.example.com"}
        return {"id": window_id, "state": "starting", "view_token": "v" * 24}

    def state(self, window_id: str) -> dict:
        return self.states.get(window_id, {"state": "unknown"})

    def result(self, window_id: str) -> dict | None:
        return self.results.pop(window_id, None)

    def close(self, window_id: str, *, cancel_only: bool = False) -> None:
        self.closed.append(window_id)
        if self.states.get(window_id, {}).get("state") == "waiting":
            self.states[window_id] = {"state": "cancelled"}
        elif not cancel_only and self.states.get(window_id, {}).get("state") == "signed_in":
            self.results.pop(window_id, None)
            self.states[window_id] = {"state": "closed"}

    def static(self, path: str, window_id: str | None = None) -> tuple[int, bytes, str]:
        self.static_for = window_id
        if path == "vnc.html":
            return 200, VNC_HTML, "text/html"
        if path == "core/rfb.js":
            return 200, b"export default class RFB {}", "text/javascript"
        return 404, b"", "text/plain"

    async def bridge(self, window_id: str, view_token: str, ws) -> None:
        await ws.send_bytes(b"RFB 003.008\n")

    def hand_over(self, window_id: str, session: dict | None = None) -> None:
        self.states[window_id] = {"state": "signed_in", "host": "www.example.com"}
        self.results[window_id] = session or SESSION

    def end(self, window_id: str, state: str) -> None:
        self.states[window_id] = {"state": state, "host": "www.example.com"}


class Clock:
    now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def backend() -> FakeBackend:
    return FakeBackend()


@pytest.fixture
def stored() -> dict:
    return {}


@pytest.fixture
def clock() -> Clock:
    return Clock()


def make_relay(backend, stored, clock, **kwargs) -> Relay:
    def on_signed_in(link: Link, session: dict) -> str:
        if session.get("cookies", [{}])[0].get("value") == "someone-else":
            return "wrong_account"
        stored[link.key] = session
        link.show(name="J. Doe")
        return "connected"

    text = PageText(service="Example", secure_host=r"(^|\.)example\.com$").with_outcomes(
        connected="<h1>Connected as {name}</h1>", wrong_account="<h1>That is another account</h1>"
    )
    kwargs.setdefault("on_signed_in", on_signed_in)
    return Relay(backend, "https://mcp.example.com/connect", text=text, clock=clock, **kwargs)


@pytest.fixture
def relay(backend, stored, clock) -> Relay:
    return make_relay(backend, stored, clock)


@pytest.fixture
def http(relay) -> TestClient:
    return TestClient(Starlette(routes=relay.routes("/connect")))


def path(link: Link) -> str:
    return link.url.removeprefix("https://mcp.example.com")


def start(http, link: Link, layout: str = "desktop") -> dict:
    return http.post(path(link) + "/start", json={"layout": layout}).json()


def state(http, link: Link) -> dict:
    return http.get(path(link) + "/state").json()


def test_a_link_is_an_unguessable_url_under_the_public_url(relay):
    link = relay.create("alice", label="alice@example.com")
    assert link.url.startswith("https://mcp.example.com/connect/") and len(link.id) == 32
    assert link.key == "alice" and link.label == "alice@example.com" and link.expires_at.endswith("+00:00")


def test_the_public_url_must_be_plain_http(backend):
    for bad in ("ftp://example.com", "https://example.com/x?y=1", "example.com"):
        with pytest.raises(ValueError):
            Relay(backend, bad)


def test_the_page_needs_no_bearer_and_is_never_cached_framed_or_referred(relay, http):
    link = relay.create("alice", label="<alice>")
    page = http.get(path(link))
    assert page.status_code == 200
    assert page.headers["cache-control"] == "no-store" and page.headers["x-frame-options"] == "DENY"
    assert (
        page.headers["referrer-policy"] == "no-referrer"
        and "frame-ancestors 'none'" in page.headers["content-security-policy"]
    )
    assert "&lt;alice&gt;" in page.text and "<alice>" not in page.text
    assert "Connect your Example account" in page.text and "Connected as {name}" in page.text


@pytest.mark.parametrize("suffix", ["", "/state", "/novnc/vnc.html"])
def test_an_unknown_link_is_the_expired_page(http, suffix):
    response = http.get("/connect/" + "x" * 32 + suffix)
    assert response.status_code == 404
    if not suffix:
        assert "This link has expired" in response.text


def test_guessing_ids_is_slowed_but_never_locks_out_a_real_link(relay, http):
    link = relay.create("alice")
    for _ in range(relay_module.MISSES_PER_ADDRESS):
        http.get("/connect/" + "y" * 32 + "/state", headers={"X-Forwarded-For": "203.0.113.9"})
    assert http.get("/connect/" + "y" * 32 + "/state", headers={"X-Forwarded-For": "203.0.113.9"}).status_code == 429
    assert http.get(path(link) + "/state", headers={"X-Forwarded-For": "203.0.113.9"}).status_code == 200


def test_a_new_link_replaces_the_old_one_and_closes_its_window(relay, http, backend):
    old = relay.create("alice")
    start(http, old)
    new = relay.create("alice")
    other = relay.create("bob")
    assert old.closed and not new.closed and not other.closed
    assert relay.links("alice") == [new]
    for _ in range(100):
        if backend.closed:
            break
        import time

        time.sleep(0.01)
    assert backend.closed == ["window-0000000000"]
    assert http.get(path(old)).status_code == 404


def test_links_are_rate_limited_per_key(relay):
    for _ in range(relay.links_per_hour):
        relay.create("alice")
    with pytest.raises(LinkLimited):
        relay.create("alice")
    relay.create("bob")


def test_the_link_expires(relay, http, clock):
    link = relay.create("alice")
    clock.now += relay.link_ttl + 1
    assert http.get(path(link)).status_code == 404 and link.closed


def test_a_saving_window_past_link_ttl_completes_once_and_clears_retired(backend, stored, clock):
    calls: list[str] = []

    def on_signed_in(link: Link, session: dict) -> str:
        calls.append(link.id)
        stored[link.key] = session
        return "connected"

    relay = make_relay(backend, stored, clock, on_signed_in=on_signed_in)
    http = TestClient(Starlette(routes=relay.routes("/connect")))
    link = relay.create("alice")
    start(http, link)
    backend.states["window-0000000000"] = {"state": "saving", "host": "www.example.com"}
    assert state(http, link)["state"] == "saving"
    clock.now += relay.link_ttl + 1
    assert http.get(path(link)).status_code == 404 and link.closed
    assert backend.closed == [] and link.state == "saving"
    backend.hand_over("window-0000000000")
    relay.tick()
    assert calls == [link.id]
    assert stored == {"alice": SESSION}
    assert link.state == "connected"
    assert relay._retired == {}
    relay.tick()
    assert calls == [link.id]
    assert http.get(path(link)).status_code == 404


def test_a_replaced_saving_window_cannot_overwrite_newer_generation_or_disconnect(backend, clock):
    generation = {"alice": 1}
    disconnected = {"alice": False}
    stored: dict[str, dict] = {}
    calls: list[tuple[str, int]] = []

    def on_signed_in(link: Link, session: dict) -> str:
        gen = link.params["generation"]
        calls.append((link.id, gen))
        if disconnected[link.key] or gen != generation[link.key]:
            return "failed"
        stored[link.key] = session
        return "connected"

    relay = make_relay(backend, stored, clock, on_signed_in=on_signed_in)
    http = TestClient(Starlette(routes=relay.routes("/connect")))
    first = relay.create("alice", params={"generation": 1})
    start(http, first)
    backend.states["window-0000000000"] = {"state": "saving", "host": "www.example.com"}
    assert state(http, first)["state"] == "saving"

    # Replacement link advances generation; expired/replaced public link stays unusable.
    generation["alice"] = 2
    second = relay.create("alice", params={"generation": 2})
    assert http.get(path(first)).status_code == 404 and first.closed
    start(http, second)
    newer_session = {"cookies": [{"name": "sid", "value": "gen-2"}]}
    backend.hand_over("window-0000000001", newer_session)
    assert state(http, second)["state"] == "connected"
    assert stored == {"alice": newer_session}

    # Stale saving window completes after replacement: consumer generation fence rejects it.
    backend.hand_over("window-0000000000", {"cookies": [{"name": "sid", "value": "gen-1"}]})
    relay.tick()
    assert stored == {"alice": newer_session}
    assert first.state == "failed"
    assert relay._retired == {}

    # Disconnect while another saving window expires: revoked authority prevents restoring access.
    generation["alice"] = 3
    third = relay.create("alice", params={"generation": 3})
    start(http, third)
    backend.states["window-0000000002"] = {"state": "saving", "host": "www.example.com"}
    assert state(http, third)["state"] == "saving"
    disconnected["alice"] = True
    stored.clear()
    clock.now += relay.link_ttl + 1
    assert http.get(path(third)).status_code == 404
    backend.hand_over("window-0000000002", {"cookies": [{"name": "sid", "value": "gen-3"}]})
    relay.tick()
    assert stored == {}
    assert third.state == "failed"
    assert relay._retired == {}
    assert [gen for _, gen in calls] == [2, 1, 3]


def test_retired_saving_windows_are_not_evicted_by_low_max_links(backend, stored, clock):
    relay = make_relay(backend, stored, clock, max_links=1, links_per_hour=10)
    http = TestClient(Starlette(routes=relay.routes("/connect")))
    link = relay.create("user-0")
    start(http, link)
    backend.states["window-0000000000"] = {"state": "saving", "host": "www.example.com"}
    assert state(http, link)["state"] == "saving"
    clock.now += relay.link_ttl + 1
    relay.tick()
    assert link.id in relay._retired
    # At max_links=1, admitting a new link is refused rather than evicting accepted saving work.
    with pytest.raises(LinkLimited):
        relay.create("user-1")
    backend.hand_over("window-0000000000")
    clock.now += 2
    relay.tick()
    assert stored == {"user-0": SESSION}
    assert relay._retired == {}
    # Once reconciled, new links are admitted again.
    next_link = relay.create("user-1")
    assert next_link.key == "user-1"


def test_retirement_reconciles_save_started_between_polls(backend, stored, clock):
    relay = make_relay(backend, stored, clock, links_per_hour=10)
    http = TestClient(Starlette(routes=relay.routes("/connect")))
    first = relay.create("alice")
    start(http, first)
    assert state(http, first)["state"] == "waiting"
    # Backend advances to saving between relay polls; link.state is still "waiting".
    backend.states["window-0000000000"] = {"state": "saving", "host": "www.example.com"}
    relay.create("alice")
    deadline = time.monotonic() + 2
    while first.id not in relay._retired and time.monotonic() < deadline:
        time.sleep(0.01)
    assert first.id in relay._retired
    assert first.view_token is None
    backend.hand_over("window-0000000000")
    clock.now += 2
    relay.tick()
    assert stored == {"alice": SESSION}
    assert first.state == "connected"
    assert relay._retired == {}


def test_transient_state_read_failure_recovers_for_retired_window(backend, stored, clock):
    relay = make_relay(backend, stored, clock, links_per_hour=10)
    http = TestClient(Starlette(routes=relay.routes("/connect")))
    link = relay.create("alice")
    start(http, link)
    backend.states["window-0000000000"] = {"state": "saving", "host": "www.example.com"}
    assert state(http, link)["state"] == "saving"
    clock.now += relay.link_ttl + 1
    relay.tick()
    assert link.id in relay._retired

    original_state = backend.state
    fail = {"once": True}

    def flaky_state(window_id):
        if fail["once"]:
            fail["once"] = False
            raise LoginUnavailable("transient")
        return original_state(window_id)

    backend.state = flaky_state
    clock.now += 2
    relay.tick()
    # Transient failure keeps the retired window alive instead of dropping it.
    assert link.id in relay._retired
    assert link.state == "saving"
    backend.hand_over("window-0000000000")
    clock.now += 5
    relay.tick()
    assert stored == {"alice": SESSION}
    assert relay._retired == {}


def test_start_sends_the_links_params_and_the_layout(relay, http, backend):
    link = relay.create("example.de", params={"site": "example.de"})
    started = start(http, link, "phone")
    assert started["state"] == "starting"
    assert started["layout"] == "phone"
    assert backend.started == [("phone", {"site": "example.de"})]
    assert start(http, link)["state"] == "starting"  # an open window is not opened twice
    assert len(backend.started) == 1


def test_a_handed_over_session_goes_to_the_hook_and_never_to_the_page(relay, http, backend, stored):
    link = relay.create("alice")
    start(http, link)
    assert state(http, link) == {
        "state": "waiting",
        "host": "accounts.example.com",
        "layout": "desktop",
        "can_restart": True,
    }
    backend.hand_over("window-0000000000")
    body = state(http, link)
    assert body == {"state": "connected", "host": "www.example.com", "name": "J. Doe"}
    assert stored == {"alice": SESSION}
    assert "s3cret" not in http.get(path(link) + "/state").text
    assert http.get(path(link)).status_code == 404  # a connected link opens nothing more
    assert start(http, link)["state"] == "connected" and len(backend.started) == 1


def test_state_reports_can_restart_false_when_start_budget_exhausted_and_closing_when_deferred(backend):
    from signin_window.relay import AttemptContext, Link, Relay

    # Verify 0.9.0 positional Link constructor compatibility.
    positional = Link("a" * 32, "k", 1.0, 2.0, "https://app.example/a", {}, "lbl", "ready", None, None, "", {"a": "1"})
    assert positional.shown == {"a": "1"} and positional.layout == ""
    assert positional.context is None

    relay = Relay(backend, "https://app.example/connect", max_starts=1)
    http = TestClient(Starlette(routes=relay.routes("/connect")))
    link = relay.create("alice", context=AttemptContext(owner="alice"))
    started = start(http, link, "phone")
    assert started["can_restart"] is False
    assert started["layout"] == "phone"
    # Atomic for_restart cancel refuses to close the last usable attempt when max_starts is exhausted.
    refused = http.post(path(link) + "/cancel", json={"for_restart": True})
    assert refused.status_code == 200
    assert refused.json()["state"] == "starting" and refused.json()["can_restart"] is False
    assert link.window_id is not None
    # Deferred cancellation marks state as closing so viewers stay detached.
    link.closing = True
    link.viewer_revoked = True
    assert state(http, link)["closing"] is True


def test_the_hook_can_refuse_with_a_state_of_its_own(relay, http, backend, stored):
    link = relay.create("alice")
    start(http, link)
    backend.hand_over("window-0000000000", {"cookies": [{"name": "sid", "value": "someone-else"}]})
    assert state(http, link)["state"] == "wrong_account" and stored == {}
    assert start(http, link)["state"] == "starting"  # try again


@pytest.mark.parametrize("outcome", ["no_such_state", "expired", "limited"])
def test_a_hook_state_the_page_has_no_message_for_is_failed(backend, stored, clock, outcome):
    relay = make_relay(backend, stored, clock, on_signed_in=lambda link, session: outcome)
    http = TestClient(Starlette(routes=relay.routes("/connect")))
    link = relay.create("alice")
    start(http, link)
    backend.hand_over("window-0000000000")
    assert state(http, link)["state"] == "failed"


def test_a_failing_hook_is_failed(backend, stored, clock):
    def broken(link, session):
        raise OSError("disk full")

    relay = make_relay(backend, stored, clock, on_signed_in=broken)
    http = TestClient(Starlette(routes=relay.routes("/connect")))
    link = relay.create("alice")
    start(http, link)
    backend.hand_over("window-0000000000")
    assert state(http, link)["state"] == "failed"


def test_without_a_hook_a_hand_over_fails(backend, clock):
    relay = Relay(backend, "https://mcp.example.com/connect", clock=clock)
    http = TestClient(Starlette(routes=relay.routes("/connect")))
    link = relay.create("alice")
    start(http, link)
    backend.hand_over("window-0000000000")
    assert state(http, link)["state"] == "failed"


def test_a_window_that_kept_its_session_reports_its_own_end(relay, http, backend):
    link = relay.create("alice")
    start(http, link)
    backend.end("window-0000000000", "connected")
    assert state(http, link)["state"] == "connected"
    other = relay.create("bob")
    start(http, other)
    backend.end("window-0000000001", "wrong_account")
    assert state(http, other)["state"] == "wrong_account"


@pytest.mark.parametrize("window_state", ["expired", "unknown", "closed", "signed_out"])
def test_other_window_ends_are_failed(relay, http, backend, window_state):
    link = relay.create("alice")
    start(http, link)
    backend.end("window-0000000000", window_state)
    assert state(http, link)["state"] == "failed"


def test_on_ended_decides_a_kept_sessions_end(backend, stored, clock):
    seen = []

    def on_ended(link, window):
        seen.append(window["state"])
        return "connected" if window.get("account") == "jane@example.com" else "failed"

    relay = make_relay(backend, stored, clock, on_ended=on_ended)
    http = TestClient(Starlette(routes=relay.routes("/connect")))
    link = relay.create("alice")
    start(http, link)
    backend.states["window-0000000000"] = {"state": "connected", "account": "jane@example.com"}
    assert state(http, link)["state"] == "connected" and seen == ["connected"]


def test_busy_unavailable_cancel_and_the_start_limit(relay, http, backend):
    link = relay.create("alice")
    backend.busy = True
    assert start(http, link)["state"] == "busy"
    backend.busy, backend.down = False, True
    assert start(http, link)["state"] == "failed"
    backend.down = False
    assert start(http, link)["state"] == "starting"
    assert http.post(path(link) + "/cancel").status_code == 204
    assert state(http, link)["state"] == "cancelled" and backend.closed == ["window-0000000000"]
    for _ in range(2):  # the third and fourth start: the busy refusal opened nothing and does not count
        assert start(http, link)["state"] == "starting"
        http.post(path(link) + "/cancel")
    assert start(http, link)["state"] == "cancelled"  # no fifth
    assert http.get(path(link)).status_code == 404


def test_the_viewer_is_novnc_plus_the_paste_add_on(relay, http):
    link = relay.create("alice")
    viewer = http.get(path(link) + "/novnc/vnc.html")
    assert viewer.status_code == 200 and b'<script type="module" src="paste.js"></script>' in viewer.content
    assert viewer.headers["x-frame-options"] == "SAMEORIGIN"
    paste = http.get(path(link) + "/novnc/paste.js")
    assert paste.status_code == 200 and paste.headers["content-type"].startswith("text/javascript")
    assert http.get(path(link) + "/novnc/core/rfb.js").status_code == 200
    assert http.get(path(link) + "/novnc/missing.js").status_code == 404


def test_the_live_view_needs_a_window_showing_its_sign_in_page(relay, http):
    link = relay.create("alice")
    with pytest.raises(WebSocketDisconnect), http.websocket_connect(path(link) + "/vnc"):
        pass
    start(http, link)
    state(http, link)
    with http.websocket_connect(path(link) + "/vnc") as ws:
        assert ws.receive_bytes() == b"RFB 003.008\n"


def test_the_app_serves_the_routes_at_its_root(backend, stored, clock):
    relay = make_relay(backend, stored, clock)
    link = relay.create("alice")
    http = TestClient(relay.app())
    assert http.get("/" + link.id).status_code == 200


def test_a_shown_field_cannot_replace_the_state():
    link = Link("x" * 32, "k", 0.0, 1.0, "https://example.com/x")
    link.show(state="connected", host="evil", name="J" * 300, **{"Bad-Name": "x"})
    assert link.public() == {"name": "J" * 100, "state": "ready", "host": ""}


def test_before_start_can_refuse_a_window_or_add_to_its_params(backend, stored, clock):
    allowed = {"ok": False}

    def before_start(link):
        if not allowed["ok"]:
            return "invite_required"
        link.params["account"] = "jane"
        return None

    text = PageText().with_outcomes(invite_required="<h1>Enter your invite code</h1>")
    relay = Relay(backend, "https://mcp.example.com/connect", text=text, before_start=before_start, clock=clock)
    http = TestClient(Starlette(routes=relay.routes("/connect")))
    link = relay.create("pending")
    assert start(http, link)["state"] == "invite_required" and backend.started == []
    allowed["ok"] = True
    assert start(http, link)["state"] == "starting"
    assert backend.started == [("desktop", {"account": "jane"})]


def test_a_saving_window_is_followed_and_not_cancelled(relay, http, backend):
    link = relay.create("alice")
    start(http, link)
    backend.states["window-0000000000"] = {"state": "saving", "host": "www.example.com"}
    assert state(http, link)["state"] == "saving"
    http.post(path(link) + "/cancel")
    assert backend.closed == [] and state(http, link)["state"] == "saving"
    backend.end("window-0000000000", "connected")
    assert state(http, link)["state"] == "connected"


def test_a_view_token_that_comes_with_a_later_state_opens_the_live_view(relay, http, backend):
    link = relay.create("alice")
    backend.start = lambda layout="desktop", **params: {"id": "window-0000000000", "state": "starting"}
    backend.states["window-0000000000"] = {"state": "starting"}
    start(http, link)
    with pytest.raises(WebSocketDisconnect), http.websocket_connect(path(link) + "/vnc"):
        pass
    backend.states["window-0000000000"] = {"state": "waiting", "view_token": "t" * 24}
    state(http, link)
    with http.websocket_connect(path(link) + "/vnc") as ws:
        assert ws.receive_bytes() == b"RFB 003.008\n"


def test_a_viewer_that_already_loads_the_paste_add_on_keeps_one_tag():
    page = b"<html><head>" + relay_module.PASTE_TAG + b"</head></html>"
    assert relay_module.with_paste(page) == page
    assert relay_module.with_paste(b"<html><head></head></html>").count(relay_module.PASTE_TAG) == 1


def test_the_viewers_files_are_asked_for_the_links_window(relay, http, backend):
    link = relay.create("alice")
    start(http, link)
    http.get(path(link) + "/novnc/vnc.html")
    assert backend.static_for == "window-0000000000"


def test_relay_forwards_host_identity_to_owned_pages_only(backend):
    relay = Relay(
        backend,
        "https://example.com/connect",
        text=PageText(identity=PageIdentity("Example", "1.2.3", "abcdef1234567890")),
    )
    link = relay.create("synthetic-account", label="Private account label")
    with TestClient(relay.app(), base_url="https://example.com") as client:
        for target, status in [("/" + link.id, 200), ("/" + "x" * 32, 404)]:
            response = client.get(target)
            assert response.status_code == status
            assert 'data-source-revision="abcdef1234567890"' in response.text
            assert "Example v1.2.3 · abcdef123456" in response.text
        relay.start(link, "desktop")
        viewer = client.get("/" + link.id + "/novnc/vnc.html")
        assert viewer.status_code == 200
        assert "page-identity" not in viewer.text
        assert "abcdef1234567890" not in viewer.text
        relay._authorize = lambda request, link, operation: False
        unavailable = client.get("/" + link.id)
        assert unavailable.status_code == 404
        assert "This sign-in request is unavailable" in unavailable.text
        assert "Private account label" not in unavailable.text
        assert 'data-source-revision="abcdef1234567890"' in unavailable.text
        assert "v" * 24 not in unavailable.text
        assert "s3cret-cookie" not in unavailable.text


def test_reopened_is_in_public_and_not_settable_via_show(relay, http, backend):
    standalone = Link("x" * 32, "k", 0.0, 1.0, "https://example.com/x")
    standalone.show(reopened=True, state="connected", name="Sam")
    assert standalone.public() == {"name": "Sam", "state": "ready", "host": ""}

    link = relay.create("alice")
    start(http, link)
    assert "reopened" not in state(http, link)
    backend.states["window-0000000000"] = {"state": "saving", "host": "accounts.example.com"}
    assert "reopened" not in state(http, link)
    backend.states["window-0000000000"] = {"state": "waiting", "host": "accounts.example.com", "reopened": True}
    assert state(http, link)["reopened"] is True
    assert link.public()["reopened"] is True
    backend.states["window-0000000000"] = {"state": "saving", "host": "accounts.example.com", "reopened": False}
    assert "reopened" not in state(http, link)


def test_real_relay_and_windows_reopen_bridges_again_and_refuses_saving_and_revoked(tmp_path):
    """Real Windows + LocalBackend + Relay: bridge works across saving -> reopen -> saving, and refuses
    saving, second saving, fenced, closed, and viewer-revoked links."""

    async def vnc_server(reader, writer):
        writer.write(b"RFB 003.008\n")
        await writer.drain()
        try:
            await reader.read(100)
        finally:
            writer.close()

    vnc_loop = asyncio.new_event_loop()
    server = vnc_loop.run_until_complete(asyncio.start_server(vnc_server, "127.0.0.1", 0))
    vnc_port = server.sockets[0].getsockname()[1]
    vnc_thread = threading.Thread(target=vnc_loop.run_forever, daemon=True)
    vnc_thread.start()

    phases: dict[str, str] = {}

    async def runner(window):
        key = window.params["key"]
        window.waiting("accounts.example.com")
        while phases.get(key) == "wait1" and not window.cancelled.is_set():
            await asyncio.sleep(0.01)
        if window.cancelled.is_set():
            return None
        window.saving()
        while phases.get(key) == "saving1" and not window.cancelled.is_set():
            await asyncio.sleep(0.01)
        if window.cancelled.is_set():
            return None
        assert window.reopen(120) is True
        while phases.get(key) == "reopen" and not window.cancelled.is_set():
            await asyncio.sleep(0.01)
        if window.cancelled.is_set():
            return None
        window.saving()
        while phases.get(key) == "saving2" and not window.cancelled.is_set():
            await asyncio.sleep(0.01)
        if not window.cancelled.is_set():
            window.finish("connected")
        return None

    def wait_state(client, link, target):
        deadline = time.monotonic() + 3.0
        body = {}
        while time.monotonic() < deadline:
            body = client.get(f"/connect/{link.id}/state").json()
            if body.get("state") == target:
                return body
            time.sleep(0.01)
        raise AssertionError(f"never {target}: {body}")

    windows = Windows(runner, slots=4, minutes=5, vnc_base=vnc_port, save_seconds=1.0)
    windows.start_display = lambda window: None
    windows.stop_display = lambda window: None
    holder: dict[str, Relay] = {}

    @contextlib.asynccontextmanager
    async def lifespan(app):
        backend = LocalBackend(windows, tmp_path)
        relay = Relay(backend, "https://example.com/connect")
        holder["relay"] = relay
        app.router.routes.extend(relay.routes("/connect"))
        async with windows.lifespan():
            yield

    try:
        app = Starlette(lifespan=lifespan)
        with TestClient(app) as client:
            try:
                relay = holder["relay"]

                # 1. Full happy path: waiting -> saving -> reopen -> saving -> connected.
                phases["alice"] = "wait1"
                link = relay.create("alice", params={"key": "alice"})
                client.post(f"/connect/{link.id}/start", json={"layout": "desktop"})
                first = wait_state(client, link, "waiting")
                assert "reopened" not in first and first["can_restart"] is True
                token = link.view_token
                assert token is not None
                assert token not in repr(link) and token not in str(link.public())
                with client.websocket_connect(f"/connect/{link.id}/vnc") as ws:
                    assert ws.receive_bytes() == b"RFB 003.008\n"

                # Saving: live view refused, token never leaks.
                phases["alice"] = "saving1"
                saving1 = wait_state(client, link, "saving")
                assert "reopened" not in saving1
                assert link.view_token == token  # kept privately so reopen can bridge
                assert token not in repr(link) and token not in str(link.public())
                assert token not in client.get(f"/connect/{link.id}").text
                with pytest.raises(WebSocketDisconnect), client.websocket_connect(f"/connect/{link.id}/vnc"):
                    pass

                # Reopen: bridges again with the same token; reopened=True and can_restart=True.
                phases["alice"] = "reopen"
                reopened = wait_state(client, link, "waiting")
                assert reopened["reopened"] is True and reopened["can_restart"] is True
                assert link.view_token == token
                assert token not in repr(link) and token not in str(link.public())
                assert token not in client.get(f"/connect/{link.id}").text
                with client.websocket_connect(f"/connect/{link.id}/vnc") as ws:
                    assert ws.receive_bytes() == b"RFB 003.008\n"

                # Transiently fenced link refuses bridge while fenced.
                link._drain_fences = 1
                try:
                    with pytest.raises(WebSocketDisconnect), client.websocket_connect(f"/connect/{link.id}/vnc"):
                        pass
                finally:
                    link._drain_fences = 0

                # Second saving: bridge refused again and reopened cleared.
                phases["alice"] = "saving2"
                saving2 = wait_state(client, link, "saving")
                assert "reopened" not in saving2
                with pytest.raises(WebSocketDisconnect), client.websocket_connect(f"/connect/{link.id}/vnc"):
                    pass

                # Completion clears token and reopened.
                phases["alice"] = "done"
                done = wait_state(client, link, "connected")
                assert "reopened" not in done
                assert link.view_token is None

                # 2. Closed (replaced) link during saving cancels backend window on reopen and refuses bridge.
                phases["bob"] = "wait1"
                bob = relay.create("bob", params={"key": "bob"})
                client.post(f"/connect/{bob.id}/start", json={"layout": "desktop"})
                wait_state(client, bob, "waiting")
                bob_wid = bob.window_id
                assert bob_wid is not None
                phases["bob"] = "saving1"
                wait_state(client, bob, "saving")
                relay.create("bob", params={"key": "bob"})
                assert bob.closed is True and bob.view_token is None
                phases["bob"] = "reopen"
                deadline = time.monotonic() + 3.0
                while (w := windows.get(bob_wid)) is not None and w.state != "waiting":
                    assert time.monotonic() < deadline
                    time.sleep(0.01)
                relay.tick()
                assert bob.state == "cancelled" and bob.window_id is None
                assert bob.id not in relay._retired
                assert bob.view_token is None
                deadline = time.monotonic() + 3.0
                while (w := windows.get(bob_wid)) is not None and w.state != "cancelled":
                    assert time.monotonic() < deadline
                    time.sleep(0.01)
                assert w is not None and w.state == "cancelled"
                with pytest.raises(WebSocketDisconnect), client.websocket_connect(f"/connect/{bob.id}/vnc"):
                    pass

                # 3. Viewer-revoked link (_retire(force=False) during saving) cancels backend window on reopen.
                phases["carol"] = "wait1"
                carol = relay.create("carol", params={"key": "carol"})
                client.post(f"/connect/{carol.id}/start", json={"layout": "desktop"})
                wait_state(client, carol, "waiting")
                carol_wid = carol.window_id
                assert carol_wid is not None
                phases["carol"] = "saving1"
                wait_state(client, carol, "saving")
                relay._retire(carol, force=False)
                assert carol.viewer_revoked is True and carol.view_token is None
                phases["carol"] = "reopen"
                deadline = time.monotonic() + 3.0
                while (w := windows.get(carol_wid)) is not None and w.state != "waiting":
                    assert time.monotonic() < deadline
                    time.sleep(0.01)
                relay.tick()
                assert carol.state == "cancelled" and carol.window_id is None
                assert carol.id not in relay._retired
                assert carol.view_token is None
                deadline = time.monotonic() + 3.0
                while (w := windows.get(carol_wid)) is not None and w.state != "cancelled":
                    assert time.monotonic() < deadline
                    time.sleep(0.01)
                assert w is not None and w.state == "cancelled"
                with pytest.raises(WebSocketDisconnect), client.websocket_connect(f"/connect/{carol.id}/vnc"):
                    pass
            finally:
                phases.clear()
    finally:
        vnc_loop.call_soon_threadsafe(vnc_loop.stop)
        vnc_thread.join(2)


@pytest.mark.parametrize("reopened", [False, True])
def test_real_relay_and_windows_reopen_cancels_like_plain_waiting(tmp_path, reopened):
    """Real Windows + LocalBackend + Relay: a reopened window is cancelled by replace, cancel,
    cancel(for_restart), drain_and_purge, and same-key create+start identically to a plain waiting window."""

    def _run_scenario(action: str) -> None:
        window_ids: list[str] = []

        async def runner(window):
            window.waiting("accounts.example.com")
            if window.params.get("do_reopen"):
                window.saving()
                assert window.reopen(120) is True
            window_ids.append(window.id)
            while not window.cancelled.is_set():
                await asyncio.sleep(0.005)
            return None

        windows = Windows(runner, slots=2, minutes=5)
        windows.start_display = lambda window: None
        windows.stop_display = lambda window: None
        holder: dict[str, Relay] = {}

        @contextlib.asynccontextmanager
        async def lifespan(app):
            backend = LocalBackend(windows, tmp_path)
            relay = Relay(backend, "https://example.com/connect")
            holder["relay"] = relay
            app.router.routes.extend(relay.routes("/connect"))
            async with windows.lifespan():
                yield

        app = Starlette(lifespan=lifespan)
        with TestClient(app) as client:
            relay = holder["relay"]
            link = relay.create("alice", params={"key": "alice", "do_reopen": reopened})
            client.post(f"/connect/{link.id}/start", json={"layout": "desktop"})
            deadline = time.monotonic() + 3.0
            body = {}
            while time.monotonic() < deadline:
                body = client.get(f"/connect/{link.id}/state").json()
                if body.get("state") == "waiting" and bool(body.get("reopened")) is reopened:
                    break
                time.sleep(0.01)
            assert body.get("state") == "waiting"
            assert bool(body.get("reopened")) is reopened
            assert body.get("can_restart") is True
            wid = window_ids[0]

            if action == "replace":
                res = relay.replace("alice")
                assert res.outcome == "created"
                assert res.link is not None and res.link is not link
                assert link.state == "cancelled" and link.reopened is False
            elif action == "cancel":
                assert client.post(f"/connect/{link.id}/cancel").status_code == 204
                assert link.state == "cancelled" and link.reopened is False
            elif action == "cancel_for_restart":
                resp = client.post(f"/connect/{link.id}/cancel", json={"for_restart": True})
                assert resp.status_code == 200
                assert resp.json()["state"] == "cancelled"
                assert "reopened" not in resp.json()
            elif action == "drain_and_purge":
                res = relay.drain_and_purge("alice")
                assert res.preserved == ()
                assert res.still_open == ()
                assert link in res.purged
                assert link.state == "cancelled" and link.reopened is False
            elif action == "create_and_start_replacement":
                new_link = relay.create("alice", params={"key": "alice", "do_reopen": False})
                client.post(f"/connect/{new_link.id}/start", json={"layout": "desktop"})
                deadline = time.monotonic() + 3.0
                while client.get(f"/connect/{new_link.id}/state").json()["state"] != "waiting":
                    assert time.monotonic() < deadline
                    time.sleep(0.01)
                relay._retire(new_link, force=True)

            deadline = time.monotonic() + 3.0
            while (w := windows.get(wid)) is not None and w.state != "cancelled":
                assert time.monotonic() < deadline
                time.sleep(0.01)
            assert w is not None and w.state == "cancelled" and w.reopened is False

    for action in (
        "replace",
        "cancel",
        "cancel_for_restart",
        "drain_and_purge",
        "create_and_start_replacement",
    ):
        _run_scenario(action)


@pytest.mark.parametrize("case", ["expired", "replaced", "cancel_race"])
def test_closed_or_revoked_saving_link_cancels_backend_window_on_reopen(tmp_path, case):
    """A link closed or viewer-revoked during saving must cancel its backend window automatically
    once the runner reopens it, freeing the slot on a 1-slot service."""
    now = [1000.0]
    phase = ["wait1"]

    async def runner(window):
        if window.params.get("second"):
            window.waiting("accounts.example.com")
            while not window.cancelled.is_set():
                await asyncio.sleep(0.005)
            return None
        window.waiting("accounts.example.com")
        while phase[0] == "wait1" and not window.cancelled.is_set():
            await asyncio.sleep(0.005)
        if window.cancelled.is_set():
            return None
        window.saving()
        while phase[0] == "saving1" and not window.cancelled.is_set():
            await asyncio.sleep(0.005)
        if window.cancelled.is_set():
            return None
        assert window.reopen(120) is True
        while not window.cancelled.is_set():
            await asyncio.sleep(0.005)
        return None

    windows = Windows(runner, slots=1, minutes=5, save_seconds=1.0)
    windows.start_display = lambda window: None
    windows.stop_display = lambda window: None
    holder: dict[str, Relay] = {}

    @contextlib.asynccontextmanager
    async def lifespan(app):
        backend = LocalBackend(windows, tmp_path)
        relay = Relay(backend, "https://example.com/connect", link_ttl=60, clock=lambda: now[0])
        holder["relay"] = relay
        app.router.routes.extend(relay.routes("/connect"))
        async with windows.lifespan():
            yield

    app = Starlette(lifespan=lifespan)
    with TestClient(app) as client:
        relay = holder["relay"]
        link = relay.create("alice", params={"key": "alice"})
        client.post(f"/connect/{link.id}/start", json={"layout": "desktop"})
        deadline = time.monotonic() + 3.0
        while client.get(f"/connect/{link.id}/state").json()["state"] != "waiting":
            assert time.monotonic() < deadline
            time.sleep(0.01)
        wid = link.window_id
        assert wid is not None

        # Enter saving on backend.
        phase[0] = "saving1"
        deadline = time.monotonic() + 3.0
        while (w := windows.get(wid)) is not None and w.state != "saving":
            assert time.monotonic() < deadline
            time.sleep(0.01)

        if case == "expired":
            deadline = time.monotonic() + 3.0
            while client.get(f"/connect/{link.id}/state").json()["state"] != "saving":
                assert time.monotonic() < deadline
                time.sleep(0.01)
            now[0] += 61.0
            relay.tick()
            assert link.closed is True and link.view_token is None
            assert link.id in relay._retired
        elif case == "replaced":
            deadline = time.monotonic() + 3.0
            while client.get(f"/connect/{link.id}/state").json()["state"] != "saving":
                assert time.monotonic() < deadline
                time.sleep(0.01)
            relay.create("alice", params={"key": "alice"})
            assert link.closed is True and link.view_token is None
            assert link.id in relay._retired
        elif case == "cancel_race":
            # Relay still thinks link is waiting while backend is already saving; cancel races saving.
            assert link.state == "waiting"
            assert client.post(f"/connect/{link.id}/cancel").status_code == 204
            assert link.viewer_revoked is True and link.view_token is None
            assert link.state == "saving"
            assert link.id in relay._retired

        # Runner reopens the window while the link is closed or viewer-revoked.
        phase[0] = "reopen"
        deadline = time.monotonic() + 3.0
        while (w := windows.get(wid)) is not None and w.state != "waiting":
            assert time.monotonic() < deadline
            time.sleep(0.01)

        # Advance clock past next_poll and tick: backend window must be cancelled automatically.
        now[0] += 2.0
        relay.tick()

        assert link.state == "cancelled"
        assert link.window_id is None
        assert link.view_token is None
        assert link.id not in relay._retired
        if case == "cancel_race":
            body = client.get(f"/connect/{link.id}/state").json()
            assert body["state"] == "cancelled"
            assert "closing" not in body

        deadline = time.monotonic() + 3.0
        while (w := windows.get(wid)) is not None and w.state != "cancelled":
            assert time.monotonic() < deadline
            time.sleep(0.01)
        assert w is not None and w.state == "cancelled"

        # The single slot is free: a new link can start without hitting busy.
        fresh = relay.create("bob", params={"second": True})
        resp = client.post(f"/connect/{fresh.id}/start", json={"layout": "desktop"})
        assert resp.status_code == 200
        assert resp.json()["state"] in ("starting", "waiting")
        relay._retire(fresh, force=True)


def test_expire_clears_view_token_synchronously_for_waiting_link():
    """Expiring a waiting link clears view_token immediately, even if link.lock is held by an in-flight poll."""
    now = [1000.0]
    backend = FakeBackend()
    relay = Relay(backend, "https://example.com/connect", link_ttl=60, clock=lambda: now[0])
    link = relay.create("alice")
    relay.start(link, "desktop")
    backend.states[link.window_id] = {"state": "waiting", "host": "accounts.example.com"}
    relay.advance(link)
    assert link.state == "waiting" and link.view_token is not None

    # Hold link.lock to simulate an in-flight poll blocking _retire().
    with link.lock:
        now[0] += 61.0
        assert relay.find(link.id, "203.0.113.1") == "expired"
        assert link.closed is True
        assert link.view_token is None
