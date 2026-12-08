"""Host authentication covers every attempt route and existing viewer streams."""

import threading

import pytest
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from signin_window.page import PageText
from signin_window.relay import AttemptContext, Relay


class Backend:
    def __init__(self):
        self.started = []
        self.closed = []
        self.released = threading.Event()

    def start(self, layout="desktop", **params):
        self.started.append(params)
        return {"id": "window", "view_token": "private-view-token"}

    def state(self, window_id):
        return {"state": "waiting"}

    def close(self, window_id):
        self.closed.append(window_id)

    def static(self, path, window_id=None):
        return 200, b"viewer", "text/html"

    async def bridge(self, window_id, token, ws):
        try:
            await ws.send_bytes(b"viewer")
            while True:
                await ws.receive()
        finally:
            self.released.set()


@pytest.fixture
def hosted():
    backend = Backend()
    enabled = [True]

    async def authorize(request, link, operation):
        # Synthetic trusted host seam; real hosts use their verified session.
        return enabled[0] and request.headers.get("x-test-actor") == link.context.owner

    relay = Relay(backend, "https://example.com/connect", authorize=authorize)
    link = relay.create(
        "private-account", label="Private account label", context=AttemptContext("owner-a", "agent-a", "target-a")
    )
    with TestClient(relay.app(), base_url="https://example.com") as client:
        yield backend, enabled, relay, link, client


def test_authenticated_links_require_private_host_assigned_context(hosted):
    backend, _, relay, link, _ = hosted
    with pytest.raises(ValueError, match="owner"):
        relay.create("account")
    assert link.public() == {"state": "ready", "host": ""}
    relay.start(link, "desktop")
    assert backend.started == [{}]
    assert "owner-a" not in repr(link)


@pytest.mark.parametrize(
    "path,method", [("", "GET"), ("/state", "GET"), ("/start", "POST"), ("/cancel", "POST"), ("/novnc/vnc.html", "GET")]
)
def test_another_actor_cannot_read_or_change_an_attempt(hosted, path, method):
    backend, _, _, link, client = hosted
    response = client.request(
        method, "/" + link.id + path, headers={"x-test-actor": "owner-b", "origin": "https://example.com"}
    )
    assert response.status_code == 404
    assert "Private account" not in response.text and "target-a" not in response.text
    assert backend.started == [] and backend.closed == []


@pytest.mark.parametrize("origin", [None, "https://other.example.com"])
def test_cookie_authenticated_mutations_refuse_missing_or_foreign_origin(hosted, origin):
    backend, _, _, link, client = hosted
    headers = {"x-test-actor": "owner-a", **({"origin": origin} if origin else {})}
    assert client.post("/" + link.id + "/start", headers=headers).status_code == 404
    assert not backend.started


def test_preview_does_not_launch_and_authorized_start_keeps_context_private(hosted):
    backend, _, _, link, client = hosted
    headers = {"x-test-actor": "owner-a", "origin": "https://example.com"}
    assert client.get("/" + link.id, headers=headers).status_code == 200
    assert not backend.started
    response = client.post("/" + link.id + "/start", headers=headers)
    assert response.status_code == 200 and len(backend.started) == 1
    assert not any(value in response.text for value in ["private-view-token", "owner-a", "agent-a", "target-a"])


def test_existing_view_is_closed_and_reaped_after_permission_is_removed(hosted):
    backend, enabled, relay, link, client = hosted
    relay.start(link, "desktop")
    link.state = "waiting"
    headers = {"x-test-actor": "owner-a", "origin": "https://example.com"}
    with client.websocket_connect("/" + link.id + "/vnc", headers=headers) as ws:
        assert ws.receive_bytes() == b"viewer"
        enabled[0] = False
        with pytest.raises(WebSocketDisconnect):
            ws.receive_bytes()
    assert backend.released.wait(2)


def test_viewer_rejects_another_actor_even_with_the_link(hosted):
    _, _, relay, link, client = hosted
    relay.start(link, "desktop")
    link.state = "waiting"
    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect(
            "/" + link.id + "/vnc", headers={"x-test-actor": "owner-b", "origin": "https://example.com"}
        ),
    ):
        pass


def test_policy_failure_never_downgrades_to_capability_access(hosted, caplog):
    _, _, relay, link, client = hosted

    def broken(*args):
        raise ValueError("private-policy-value")

    relay._authorize = broken
    assert client.get("/" + link.id).status_code == 404
    assert "private-policy-value" not in caplog.text


@pytest.mark.parametrize("url", ["https://other.example.com", "//other.example.com", "/\\other", "/\nother"])
def test_return_navigation_is_local(url):
    with pytest.raises(ValueError):
        PageText(return_url=url)


def test_vnc_frames_within_lease_do_not_call_authorize_per_frame():
    calls = 0

    class EchoBackend(Backend):
        async def bridge(self, window_id, token, ws):
            try:
                for _ in range(15):
                    msg = await ws.receive()
                    if msg["type"] == "websocket.disconnect":
                        return
                    await ws.send_bytes(msg["bytes"])
            finally:
                self.released.set()

    async def authorize(request, link, operation):
        nonlocal calls
        if operation == "vnc":
            calls += 1
        return request.headers.get("x-test-actor") == link.context.owner

    backend = EchoBackend()
    relay = Relay(backend, "https://example.com/connect", authorize=authorize)
    link = relay.create("account", context=AttemptContext("owner-a", "agent-a", "target-a"))
    relay.start(link, "desktop")
    link.state = "waiting"
    headers = {"x-test-actor": "owner-a", "origin": "https://example.com"}
    with TestClient(relay.app(), base_url="https://example.com") as client:
        with client.websocket_connect("/" + link.id + "/vnc", headers=headers) as ws:
            for i in range(15):
                ws.send_bytes(f"frame-{i}".encode())
                assert ws.receive_bytes() == f"frame-{i}".encode()
    assert backend.released.wait(2)
    # 30 frame operations (15 receive + 15 send_bytes) must stay bounded by handshake + periodic watch, never 30+.
    assert 1 <= calls <= 4


@pytest.mark.parametrize("allow_after_stall", [False, True])
def test_vnc_gates_frames_past_lease_while_slow_authorize_runs(allow_after_stall):
    import asyncio
    import time

    gate_started = threading.Event()
    send_started = threading.Event()
    release_auth = threading.Event()
    forwarded: list[bytes] = []
    sent_after_stall: list[bytes] = []
    call_count = 0

    class GateBackend(Backend):
        async def bridge(self, window_id, token, ws):
            try:
                await ws.send_bytes(b"initial")

                async def downstream():
                    while not gate_started.is_set():
                        await asyncio.sleep(0.005)
                    send_started.set()
                    await ws.send_bytes(b"server-gated")
                    sent_after_stall.append(b"server-gated")

                async def upstream():
                    while True:
                        msg = await ws.receive()
                        if msg["type"] == "websocket.disconnect":
                            return
                        forwarded.append(msg["bytes"])
                        await ws.send_bytes(b"echo:" + msg["bytes"])

                tasks = [asyncio.create_task(downstream()), asyncio.create_task(upstream())]
                try:
                    done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                    for task in done:
                        task.result()
                finally:
                    for task in tasks:
                        task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
            finally:
                self.released.set()

    async def authorize(request, link, operation):
        nonlocal call_count
        if operation != "vnc":
            return True
        call_count += 1
        if call_count == 2:
            gate_started.set()
            while not release_auth.is_set():
                await asyncio.sleep(0.01)
            return allow_after_stall
        return allow_after_stall if call_count > 2 else True

    backend = GateBackend()
    relay = Relay(backend, "https://example.com/connect", authorize=authorize)
    link = relay.create("account", context=AttemptContext("owner-a", "agent-a", "target-a"))
    relay.start(link, "desktop")
    link.state = "waiting"
    headers = {"x-test-actor": "owner-a", "origin": "https://example.com"}
    with TestClient(relay.app(), base_url="https://example.com") as client:
        with client.websocket_connect("/" + link.id + "/vnc", headers=headers) as ws:
            assert ws.receive_bytes() == b"initial"
            assert gate_started.wait(2), "watch() did not enter slow authorize after 250ms lease"
            assert send_started.wait(2), "downstream did not attempt send_bytes during expired lease"
            # Send a client frame while lease is expired and watch() is blocked in slow authorize.
            ws.send_bytes(b"gated-frame")
            # Give the event loop a moment to park both receive() and send_bytes() on lease_updated.wait().
            time.sleep(0.05)
            assert forwarded == [] and sent_after_stall == []
            release_auth.set()
            if allow_after_stall:
                received = {ws.receive_bytes(), ws.receive_bytes()}
                assert received == {b"server-gated", b"echo:gated-frame"}
            else:
                with pytest.raises(WebSocketDisconnect):
                    ws.receive_bytes()
    assert backend.released.wait(2)
    assert forwarded == ([b"gated-frame"] if allow_after_stall else [])
    assert sent_after_stall == ([b"server-gated"] if allow_after_stall else [])


def test_unauthenticated_vnc_guard_stops_frames_when_link_leaves_waiting():
    forwarded: list[bytes] = []

    class EchoBackend(Backend):
        async def bridge(self, window_id, token, ws):
            try:
                await ws.send_bytes(b"ready")
                msg = await ws.receive()
                forwarded.append(msg["bytes"])
            finally:
                self.released.set()

    backend = EchoBackend()
    relay = Relay(backend, "https://example.com/connect")
    link = relay.create("account")
    relay.start(link, "desktop")
    link.state = "waiting"
    with TestClient(relay.app(), base_url="https://example.com") as client:
        with client.websocket_connect("/" + link.id + "/vnc") as ws:
            assert ws.receive_bytes() == b"ready"
            link.state = "saving"
            ws.send_bytes(b"late-input")
            with pytest.raises(WebSocketDisconnect):
                ws.receive_bytes()
    assert backend.released.wait(2)
    assert forwarded == []
