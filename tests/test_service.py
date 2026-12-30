"""The login service's windows and API, with fake runners and no display: slots, the one-time hand-over, kept
sessions, one window per key, time limits, the shared lock, and the bearer and view token on every route."""

from __future__ import annotations

import asyncio
import json
import socket
import sys
import threading
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from signin_window import service
from signin_window.connections import PageIdentity
from signin_window.service import Windows, build_app

TOKEN = "t" * 40
AUTH = {"Authorization": f"Bearer {TOKEN}"}


@pytest.mark.parametrize("direction", ["input", "output"])
def test_saving_revokes_an_existing_stream_before_the_periodic_watcher_runs(direction):
    async def scenario():
        viewable = True

        async def pending():
            await asyncio.Future()

        async def after_saving(value):
            nonlocal viewable
            viewable = False
            return value

        ws = SimpleNamespace(
            receive=(lambda: after_saving({"type": "websocket.receive", "bytes": b"late input"}))
            if direction == "input"
            else pending,
            send_bytes=AsyncMock(),
            close=AsyncMock(),
        )
        reader = SimpleNamespace(
            read=(lambda size: after_saving(b"private pixels")) if direction == "output" else lambda size: pending()
        )
        writer = SimpleNamespace(write=Mock(), drain=AsyncMock(), close=Mock())
        await service._pipe(ws, reader, writer, lambda: viewable)
        writer.write.assert_not_called()
        ws.send_bytes.assert_not_called()
        ws.close.assert_awaited_once()

    asyncio.run(scenario())


class Clock:
    now = 1000.0

    def __call__(self) -> float:
        return self.now


def no_display(windows: Windows) -> Windows:
    windows.start_display = lambda window: None  # no Xvfb in tests
    windows.stop_display = lambda window: window.procs.clear()
    return windows


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def waiting_until(release: dict, outcome=None):
    """A runner that shows the sign-in page, then waits until a test releases it."""

    async def runner(window):
        window.waiting("accounts.example.com")
        while not release.get(window.id):
            await asyncio.sleep(0.01)
        if outcome is not None:
            return outcome(window)
        return {"cookies": [{"name": "sid", "value": "secret"}]}

    return runner


def poll(client: TestClient, window_id: str, until: str) -> dict:
    for _ in range(300):
        body = client.get(f"/logins/{window_id}", headers=AUTH).json()
        if body.get("state") == until:
            return body
        time.sleep(0.01)
    raise AssertionError(f"never {until}: {body}")


def app_for(windows: Windows, tmp_path, **kwargs):
    return build_app(windows, token=TOKEN, novnc_dir=tmp_path, **kwargs)


def test_every_route_but_health_novnc_and_the_view_needs_the_bearer(tmp_path):
    (tmp_path / "vnc.html").write_text("<html></html>")
    app = app_for(no_display(Windows(waiting_until({}))), tmp_path)
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        assert client.get("/novnc/vnc.html").status_code == 200
        assert client.post("/logins", json={}).status_code == 401
        assert client.post("/logins", json={}, headers={"Authorization": "Bearer wrong"}).status_code == 401
        assert client.get("/logins/abc", headers=AUTH).status_code == 404
        assert client.get("/view/abc").status_code == 404  # the view needs its token
        with pytest.raises(WebSocketDisconnect), client.websocket_connect("/logins/abc/vnc"):
            pass


def test_a_short_bearer_is_refused(tmp_path):
    with pytest.raises(ValueError):
        build_app(Windows(waiting_until({})), token="short", novnc_dir=tmp_path)


def test_a_handed_over_session_is_taken_once_and_frees_the_slot(tmp_path):
    release: dict = {}
    app = app_for(no_display(Windows(waiting_until(release))), tmp_path)
    with TestClient(app) as client:
        started = client.post("/logins", json={"layout": "phone"}, headers=AUTH)
        assert started.status_code == 201 and started.json()["layout"] == "phone" and started.json()["view_token"]
        window_id = started.json()["id"]
        assert poll(client, window_id, "waiting")["host"] == "accounts.example.com"
        assert client.post("/logins", json={}, headers=AUTH).status_code == 503  # the only slot is taken
        assert client.post(f"/logins/{window_id}/result", headers=AUTH).status_code == 409  # not signed in yet
        release[window_id] = True
        assert "secret" not in str(poll(client, window_id, "signed_in"))  # the state never carries the session
        taken = client.post(f"/logins/{window_id}/result", headers=AUTH)
        assert taken.status_code == 200 and taken.json()["cookies"][0]["value"] == "secret"
        assert client.post(f"/logins/{window_id}/result", headers=AUTH).status_code == 409  # once only
        assert client.get(f"/logins/{window_id}", headers=AUTH).json()["state"] == "closed"
        assert client.post("/logins", json={}, headers=AUTH).status_code == 201  # the slot is free again


def test_a_kept_session_ends_in_the_runners_own_state_with_its_report(tmp_path):
    release: dict = {}

    def connected(window):
        window.report(account="jane@example.com")
        window.finish("connected")

    app = app_for(no_display(Windows(waiting_until(release, connected))), tmp_path)
    with TestClient(app) as client:
        window_id = client.post("/logins", json={}, headers=AUTH).json()["id"]
        release[window_id] = True
        body = poll(client, window_id, "connected")
        assert body["account"] == "jane@example.com"
        assert client.post(f"/logins/{window_id}/result", headers=AUTH).status_code == 409  # nothing to hand over


def test_a_runner_cannot_report_over_the_windows_own_fields_or_finish_in_an_open_state():
    window = service.Window("w" * 24, "desktop", 0, 0.0, 10.0)
    window.report(state="connected", id="x", account="a")
    assert window.public()["state"] == "starting" and window.public()["id"] == "w" * 24
    assert window.public()["account"] == "a"
    for state in ("waiting", "signed_in", "Bad State"):
        with pytest.raises(ValueError):
            window.finish(state)


def test_a_failing_runner_ends_failed_with_its_error_type(tmp_path):
    async def runner(window):
        window.waiting()
        raise RuntimeError("the page broke")

    app = app_for(no_display(Windows(runner)), tmp_path)
    with TestClient(app) as client:
        window_id = client.post("/logins", json={}, headers=AUTH).json()["id"]
        assert poll(client, window_id, "failed")["error"] == "RuntimeError"


def test_a_runner_that_returns_nothing_failed(tmp_path):
    async def runner(window):
        window.waiting()

    app = app_for(no_display(Windows(runner)), tmp_path)
    with TestClient(app) as client:
        window_id = client.post("/logins", json={}, headers=AUTH).json()["id"]
        assert poll(client, window_id, "failed")["error"] == "no_session"


def test_start_params_validate_the_request_and_reach_the_runner(tmp_path):
    seen = {}

    async def runner(window):
        seen.update(window.params)
        window.waiting()
        await asyncio.sleep(5)

    def start_params(body):
        if body.get("site") not in ("example.com", "example.org"):
            raise ValueError("site")
        return {"site": body["site"], "key": body["site"]}

    app = app_for(no_display(Windows(runner, slots=2)), tmp_path, start_params=start_params)
    with TestClient(app) as client:
        assert client.post("/logins", json={"site": "evil.example"}, headers=AUTH).status_code == 400
        window_id = client.post("/logins", json={"site": "example.org"}, headers=AUTH).json()["id"]
        poll(client, window_id, "waiting")
        assert seen == {"site": "example.org", "key": "example.org"}


def test_a_newer_window_for_the_same_key_cancels_the_older(tmp_path):
    def start_params(body):
        return {"key": body.get("account")}

    app = app_for(no_display(Windows(waiting_until({}), slots=2)), tmp_path, start_params=start_params)
    with TestClient(app) as client:
        first = client.post("/logins", json={"account": "a"}, headers=AUTH).json()["id"]
        other = client.post("/logins", json={"account": "b"}, headers=AUTH).json()["id"]
        poll(client, first, "waiting")
        client.post("/logins", json={"account": "a"}, headers=AUTH)
        poll(client, first, "cancelled")
        assert client.get(f"/logins/{other}", headers=AUTH).json()["state"] == "waiting"


def test_cancel_closes_an_open_window(tmp_path):
    app = app_for(no_display(Windows(waiting_until({}))), tmp_path)
    with TestClient(app) as client:
        window_id = client.post("/logins", json={}, headers=AUTH).json()["id"]
        poll(client, window_id, "waiting")
        assert client.delete(f"/logins/{window_id}", headers=AUTH).status_code == 204
        poll(client, window_id, "cancelled")


def test_windows_past_their_time_expire_and_ended_ones_are_forgotten(tmp_path):
    clock, release = Clock(), {}
    windows = no_display(Windows(waiting_until(release), minutes=15, clock=clock))
    app = app_for(windows, tmp_path)
    with TestClient(app) as client:
        window_id = client.post("/logins", json={}, headers=AUTH).json()["id"]
        poll(client, window_id, "waiting")
        clock.now += 16 * 60
        poll(client, window_id, "expired")
        clock.now += service.ENDED_TTL + 1
        assert client.get(f"/logins/{window_id}", headers=AUTH).status_code == 404
        assert client.post("/logins", json={}, headers=AUTH).status_code == 201


def test_a_session_nobody_takes_is_dropped(tmp_path):
    clock, release = Clock(), {}
    app = app_for(no_display(Windows(waiting_until(release), clock=clock)), tmp_path)
    with TestClient(app) as client:
        window_id = client.post("/logins", json={}, headers=AUTH).json()["id"]
        release[window_id] = True
        poll(client, window_id, "signed_in")
        clock.now += service.RESULT_TTL + 1
        assert client.get(f"/logins/{window_id}", headers=AUTH).json()["state"] == "expired"
        assert client.post(f"/logins/{window_id}/result", headers=AUTH).status_code == 409


def test_a_window_that_cannot_get_the_shared_lock_is_busy(tmp_path):
    lock = threading.Lock()
    lock.acquire()
    app = app_for(no_display(Windows(waiting_until({}), lock=lock, lock_wait=0.05)), tmp_path)
    with TestClient(app) as client:
        window_id = client.post("/logins", json={}, headers=AUTH).json()["id"]
        poll(client, window_id, "busy")
    lock.release()


def test_a_threaded_runner_holds_the_lock_until_it_has_stopped(tmp_path):
    lock, stopped = threading.Lock(), threading.Event()

    def runner(window):  # a plain function: runs in a thread, polls window.cancelled
        window.waiting()
        while not window.cancelled.wait(0.01):
            pass
        time.sleep(0.2)  # the browser takes a moment to close
        stopped.set()

    app = app_for(no_display(Windows(runner, lock=lock)), tmp_path)
    with TestClient(app) as client:
        window_id = client.post("/logins", json={}, headers=AUTH).json()["id"]
        poll(client, window_id, "waiting")
        assert lock.locked()
        client.delete(f"/logins/{window_id}", headers=AUTH)
        poll(client, window_id, "cancelled")
        for _ in range(100):
            if not lock.locked():
                break
            time.sleep(0.01)
        assert stopped.is_set() and not lock.locked()


def test_the_view_and_its_stream_need_the_windows_view_token(tmp_path):
    app = app_for(no_display(Windows(waiting_until({}))), tmp_path, title="Sign in to <Example>")
    with TestClient(app) as client:
        started = client.post("/logins", json={}, headers=AUTH).json()
        window_id, token = started["id"], started["view_token"]
        poll(client, window_id, "waiting")
        assert client.get(f"/view/{window_id}?t=wrong").status_code == 404
        page = client.get(f"/view/{window_id}?t={token}")
        assert page.status_code == 200 and "Sign in to &lt;Example&gt;" in page.text
        assert page.headers["cache-control"] == "no-store"
        assert client.get(f"/view/{window_id}/state?t={token}").json()["state"] == "waiting"
        with pytest.raises(WebSocketDisconnect), client.websocket_connect(f"/logins/{window_id}/vnc?t=wrong"):
            pass


def test_the_stream_is_only_open_while_the_sign_in_page_is_shown(tmp_path):
    async def runner(window):
        await asyncio.sleep(5)  # never reaches the sign-in page

    app = app_for(no_display(Windows(runner)), tmp_path)
    with TestClient(app) as client:
        started = client.post("/logins", json={}, headers=AUTH).json()
        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect(f"/logins/{started['id']}/vnc?t={started['view_token']}"),
        ):
            pass


def test_the_stream_relays_the_windows_vnc_bytes(tmp_path):
    received: list[bytes] = []

    async def vnc_server(reader, writer):
        writer.write(b"RFB 003.008\n")
        await writer.drain()
        received.append(await reader.read(100))
        writer.close()

    loop = asyncio.new_event_loop()
    server = loop.run_until_complete(asyncio.start_server(vnc_server, "127.0.0.1", 0))
    port = server.sockets[0].getsockname()[1]
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    try:
        app = app_for(no_display(Windows(waiting_until({}), vnc_base=port)), tmp_path)
        with TestClient(app) as client:
            started = client.post("/logins", json={}, headers=AUTH).json()
            poll(client, started["id"], "waiting")
            with client.websocket_connect(f"/logins/{started['id']}/vnc?t={started['view_token']}") as ws:
                assert ws.receive_bytes() == b"RFB 003.008\n"
                ws.send_bytes(b"RFB 003.008\n")
        for _ in range(100):
            if received:
                break
            time.sleep(0.01)
        assert received == [b"RFB 003.008\n"]
    finally:
        loop.call_soon_threadsafe(loop.stop)
        thread.join(2)


def test_slots_are_bounded():
    with pytest.raises(ValueError):
        Windows(waiting_until({}), slots=0)
    with pytest.raises(ValueError):
        Windows(waiting_until({}), slots=10)


def test_parent_cancellation_drains_stream_and_closes_real_vnc_socket():
    from anyio import CancelScope

    async def exercise():
        closed = asyncio.Event()

        async def vnc(reader, writer):
            try:
                await reader.read()
            finally:
                writer.close()
                await writer.wait_closed()
                closed.set()

        class Browser:
            ended = False

            async def receive(self):
                await asyncio.Event().wait()

            async def close(self):
                self.ended = True

        server = await asyncio.start_server(vnc, "127.0.0.1", 0)
        reader, writer = await asyncio.open_connection("127.0.0.1", server.sockets[0].getsockname()[1])
        browser = Browser()
        try:
            with CancelScope() as scope:
                asyncio.get_running_loop().call_soon(scope.cancel)
                await service._pipe(browser, reader, writer, lambda: True)
            await asyncio.wait_for(closed.wait(), 1)
            assert writer.is_closing() and browser.ended
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(exercise())


def fake_x(tmp_path):
    """Stand-ins for Xvfb (makes its socket, then waits) and x11vnc (listens on -rfbport, then waits)."""
    xvfb, x11vnc = tmp_path / "Xvfb", tmp_path / "x11vnc"
    xvfb.write_text(
        f"#!/bin/sh\nmkdir -p {tmp_path}/.X11-unix\nn=${{1#:}}\ntouch {tmp_path}/.X11-unix/X$n\nexec sleep 30\n"
    )
    x11vnc.write_text(
        f"#!{sys.executable}\nimport socket, sys, time\n"
        "port = int(sys.argv[sys.argv.index('-rfbport') + 1])\n"
        "s = socket.socket(); s.bind(('127.0.0.1', port)); s.listen(); time.sleep(30)\n"
    )
    for script in (xvfb, x11vnc):
        script.chmod(0o755)
    return str(xvfb), str(x11vnc)


def test_the_display_and_its_vnc_server_start_and_stop(tmp_path, monkeypatch):
    xvfb, x11vnc = fake_x(tmp_path)
    monkeypatch.setattr(Windows, "x_tmp", tmp_path)
    windows = Windows(waiting_until({}), xvfb=xvfb, x11vnc=x11vnc, vnc_base=free_port())
    window = service.Window("w" * 24, "desktop", 0, 0.0, 10.0)
    windows.start_display(window)
    procs = list(window.procs)
    assert len(procs) == 2 and all(proc.poll() is None for proc in procs)
    assert window.display == ":90" and (tmp_path / ".X11-unix" / "X90").exists()
    windows.stop_display(window)
    assert window.procs == [] and all(proc.poll() is not None for proc in procs)


def test_a_display_or_port_still_held_is_skipped(tmp_path, monkeypatch):
    xvfb, x11vnc = fake_x(tmp_path)
    monkeypatch.setattr(Windows, "x_tmp", tmp_path)
    (tmp_path / ".X90-lock").write_text("12345")  # a display not released yet
    port = free_port()
    held = socket.socket()
    held.bind(("127.0.0.1", port))  # the last window's VNC port, not released yet
    try:
        windows = Windows(waiting_until({}), xvfb=xvfb, x11vnc=x11vnc, vnc_base=port)
        window = service.Window("w" * 24, "desktop", 0, 0.0, 10.0)
        windows.start_display(window)
        assert window.display == ":91" and window.vnc_port != port
        windows.stop_display(window)
    finally:
        held.close()


def test_a_display_that_exits_at_once_is_an_error(tmp_path, monkeypatch):
    monkeypatch.setattr(Windows, "x_tmp", tmp_path)
    windows = Windows(waiting_until({}), xvfb="/bin/false", x11vnc="/bin/false")
    window = service.Window("w" * 24, "desktop", 0, 0.0, 10.0)
    with pytest.raises(RuntimeError):
        windows.start_display(window)
    windows.stop_display(window)


def fake_xvnc(tmp_path):
    """Stand-in for Xvnc: records argv, creates the X11 socket, binds -rfbport, then waits."""
    argv_log = tmp_path / "xvnc.argv"
    xvnc = tmp_path / "Xvnc"
    xvnc.write_text(
        f"#!{sys.executable}\nimport json, pathlib, socket, sys, time\n"
        f"pathlib.Path({str(argv_log)!r}).write_text(json.dumps(sys.argv[1:]))\n"
        f"x_dir = pathlib.Path({str(tmp_path / '.X11-unix')!r}); x_dir.mkdir(parents=True, exist_ok=True)\n"
        "display_num = sys.argv[1].lstrip(':')\n"
        "(x_dir / f'X{display_num}').touch()\n"
        "port = int(sys.argv[sys.argv.index('-rfbport') + 1])\n"
        "s = socket.socket(); s.bind(('127.0.0.1', port)); s.listen(); time.sleep(30)\n"
    )
    xvnc.chmod(0o755)
    return str(xvnc), argv_log


def test_xvnc_starts_single_process_with_hardened_flags_and_stops(tmp_path, monkeypatch):
    import json

    xvnc, argv_log = fake_xvnc(tmp_path)
    monkeypatch.setattr(Windows, "x_tmp", tmp_path)
    port = free_port()
    windows = Windows(waiting_until({}), xvnc=xvnc, vnc_base=port)
    assert windows.xvnc == xvnc and windows.xvfb is None and windows.x11vnc is None
    window = service.Window("w" * 24, "desktop", 0, 0.0, 10.0)
    windows.start_display(window)
    procs = list(window.procs)
    assert len(procs) == 1 and procs[0].poll() is None
    assert window.display == ":90" and (tmp_path / ".X11-unix" / "X90").exists()
    argv = json.loads(argv_log.read_text())
    assert argv[0] == ":90"
    assert "-geometry" in argv and argv[argv.index("-geometry") + 1] == f"{window.size[0]}x{window.size[1]}"
    assert "-rfbport" in argv and argv[argv.index("-rfbport") + 1] == str(window.vnc_port)
    assert "-localhost" in argv and "-UseIPv6=0" in argv and "-AlwaysShared" in argv
    assert "-AcceptSetDesktopSize=0" in argv and "-AcceptCutText=0" in argv and "-SendCutText=0" in argv
    windows.stop_display(window)
    assert window.procs == [] and procs[0].poll() is not None


def test_xvnc_validation_rejects_empty_or_conflicting_options():
    for bad in ("", "   "):
        with pytest.raises(ValueError, match="xvnc"):
            Windows(waiting_until({}), xvnc=bad)
    with pytest.raises(ValueError, match="existing display"):
        Windows(waiting_until({}), xvnc="Xvnc", display=":99")
    with pytest.raises(ValueError, match="xvfb or x11vnc"):
        Windows(waiting_until({}), xvnc="Xvnc", x11vnc="x11vnc")
    with pytest.raises(ValueError, match="xvfb or x11vnc"):
        Windows(waiting_until({}), xvnc="Xvnc", xvfb="Xvfb")
    default_windows = Windows(waiting_until({}))
    assert default_windows.xvfb == "Xvfb" and default_windows.x11vnc == "x11vnc" and default_windows.xvnc is None


def test_xvnc_that_exits_at_once_is_an_error(tmp_path, monkeypatch):
    monkeypatch.setattr(Windows, "x_tmp", tmp_path)
    windows = Windows(waiting_until({}), xvnc="/bin/false")
    window = service.Window("w" * 24, "desktop", 0, 0.0, 10.0)
    with pytest.raises(RuntimeError, match="Xvnc did not start"):
        windows.start_display(window)
    windows.stop_display(window)


def test_a_window_saving_a_kept_session_closes_its_view_and_finishes_through_a_cancel(tmp_path):
    release, saved = {}, threading.Event()

    def runner(window):  # a plain function, like a sync browser library's
        window.waiting("accounts.example.com")
        while not release.get(window.id):
            if window.cancelled.wait(0.01):
                return None
        window.saving()
        time.sleep(0.3)  # writing the snapshot; a cancel meanwhile changes nothing
        saved.set()
        window.finish("connected")

    def start_params(body):
        return {"key": body.get("account")}

    app = app_for(no_display(Windows(runner, slots=2)), tmp_path, start_params=start_params)
    with TestClient(app) as client:
        started = client.post("/logins", json={"account": "a"}, headers=AUTH).json()
        window_id = started["id"]
        poll(client, window_id, "waiting")
        release[window_id] = True
        poll(client, window_id, "saving")
        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect(f"/logins/{window_id}/vnc?t={started['view_token']}"),
        ):
            pass  # no live view while saving
        client.delete(f"/logins/{window_id}", headers=AUTH)  # ignored
        client.post("/logins", json={"account": "a"}, headers=AUTH)  # a newer window does not cancel it either
        poll(client, window_id, "connected")
        assert saved.is_set()


def test_close_key_closes_every_window_of_a_key(tmp_path):
    def start_params(body):
        return {"key": body.get("account")}

    windows = no_display(Windows(waiting_until({}), slots=3))
    app = app_for(windows, tmp_path, start_params=start_params)
    with TestClient(app) as client:
        mine = client.post("/logins", json={"account": "a"}, headers=AUTH).json()["id"]
        other = client.post("/logins", json={"account": "b"}, headers=AUTH).json()["id"]
        poll(client, mine, "waiting")
        poll(client, other, "waiting")
        client.portal.call(windows.close_key, "a")
        poll(client, mine, "cancelled")
        assert client.get(f"/logins/{other}", headers=AUTH).json()["state"] == "waiting"


def test_without_the_direct_view_the_live_view_needs_the_bearer_too(tmp_path):
    app = app_for(no_display(Windows(waiting_until({}))), tmp_path, direct_view=False)
    with TestClient(app) as client:
        started = client.post("/logins", json={}, headers=AUTH).json()
        poll(client, started["id"], "waiting")
        assert client.get(f"/view/{started['id']}?t={started['view_token']}").status_code == 401
        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect(f"/logins/{started['id']}/vnc?t={started['view_token']}"),
        ):
            pass  # the token alone opens nothing


def test_direct_view_stamps_only_its_owned_shell_without_changing_admission_or_state(tmp_path, caplog):
    vendor = "<html><body>Unmodified synthetic viewer</body></html>"
    (tmp_path / "vnc.html").write_text(vendor)
    identity = PageIdentity('<img src=x onerror="bad()">', '1.2.3" <dev>', 'abcdef1234567890" <revision>')
    app = app_for(no_display(Windows(waiting_until({}))), tmp_path, identity=identity)
    with TestClient(app) as client:
        started = client.post("/logins", json={}, headers=AUTH).json()
        window_id, view_token = started["id"], started["view_token"]
        poll(client, window_id, "waiting")
        assert client.get(f"/view/{window_id}?t=wrong").status_code == 404
        response = client.get(f"/view/{window_id}?t={view_token}")
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-frame-options"] == "DENY"
        assert 'data-source-revision="abcdef1234567890&quot; &lt;revision&gt;"' in response.text
        assert "&lt;img src=x onerror=&quot;bad()&quot;&gt; v1.2.3&quot; &lt;dev&gt;" in response.text
        assert "<img src=x" not in response.text
        assert "<code>abcdef1234567890&quot; &lt;revision&gt;</code>" in response.text
        assert view_token not in response.text and "secret" not in response.text
        assert client.get(f"/view/{window_id}/state?t={view_token}").json() == {
            "state": "waiting",
            "host": "accounts.example.com",
            "reopened": False,
        }
        assert client.get("/novnc/vnc.html").text == vendor
        assert client.get(f"/logins/{window_id}").status_code == 401
        assert view_token not in caplog.text and "secret" not in caplog.text


def test_direct_view_without_identity_keeps_the_existing_shell(tmp_path):
    app = app_for(no_display(Windows(waiting_until({}))), tmp_path)
    with TestClient(app) as client:
        started = client.post("/logins", json={}, headers=AUTH).json()
        response = client.get(f"/view/{started['id']}?t={started['view_token']}")
        assert response.text == service.VIEW_PAGE.replace("{{TITLE}}", "Sign in")


def test_close_all_drains_display_startup_handoff():
    async def exercise():
        started = threading.Event()
        release = threading.Event()
        stopped = []

        async def runner(window):
            window.waiting()
            await asyncio.Event().wait()

        windows = Windows(runner)

        def slow_start_display(window):
            started.set()
            release.wait(timeout=2)

        windows.start_display = slow_start_display
        windows.stop_display = lambda window: stopped.append(window.id)

        start_task = asyncio.create_task(windows.start())
        await asyncio.to_thread(started.wait, 2)
        close_task = asyncio.create_task(windows.close_all())
        await asyncio.sleep(0.02)
        assert not close_task.done()
        release.set()
        await asyncio.wait_for(close_task, timeout=2)
        try:
            await asyncio.wait_for(start_task, timeout=2)
        except asyncio.CancelledError:
            pass
        assert len(stopped) == 1
        assert all(w.ended_at is not None for w in windows._windows.values())

    asyncio.run(exercise())


def test_cancelling_start_during_display_startup_stops_display_and_runner():
    async def exercise():
        started = threading.Event()
        release = threading.Event()
        stopped = []

        async def runner(window):
            window.waiting()
            await asyncio.Event().wait()

        windows = Windows(runner)
        windows.start_display = lambda window: (started.set(), release.wait(timeout=2))
        windows.stop_display = lambda window: stopped.append(window.id)

        start_task = asyncio.create_task(windows.start())
        await asyncio.to_thread(started.wait, 2)
        start_task.cancel()
        await asyncio.sleep(0.02)
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(start_task, timeout=2)
        assert len(stopped) == 1
        assert all(w.ended_at is not None for w in windows._windows.values())

    asyncio.run(exercise())


def test_reopen_from_saving_sets_waiting_new_deadline_and_public_reopened():
    clock = Clock()
    clock.now = 1000.0
    window = service.Window("w" * 24, "desktop", 0, clock.now, clock.now + 60.0, _clock=clock, _limit=300.0)
    window.waiting("accounts.example.com")
    window.saving()
    first_saving_at = window.saving_at
    assert first_saving_at is not None
    assert window.public()["reopened"] is False

    clock.now = 1050.0
    assert window.reopen(120) is True
    assert window.state == "waiting"
    assert window.deadline == 1170.0
    assert window.saving_at is None
    assert window.reopened is True
    assert window.public()["reopened"] is True

    # A runner cannot overwrite reopened via report().
    window.report(reopened="no")
    assert window.public()["reopened"] is True

    # Calling saving() again restores saving, refreshes saving_at, and clears reopened.
    time.sleep(0.005)
    window.saving()
    assert window.state == "saving"
    assert window.saving_at is not None and window.saving_at > first_saving_at
    assert window.reopened is False
    assert window.public()["reopened"] is False


def test_reopen_from_non_saving_states_is_a_noop_and_returns_false():
    clock = Clock()
    clock.now = 1000.0
    for state in ("starting", "waiting", "signed_in", "connected", "expired", "cancelled", "failed"):
        window = service.Window("w" * 24, "desktop", 0, clock.now, clock.now + 60.0, state=state, _clock=clock)
        before_deadline = window.deadline
        before_saving_at = window.saving_at
        assert window.reopen(30) is False
        assert window.state == state
        assert window.deadline == before_deadline
        assert window.saving_at == before_saving_at
        assert window.reopened is False
        assert window.public()["reopened"] is False


def test_reopen_rejects_invalid_seconds_and_caps_at_service_limit():
    clock = Clock()
    clock.now = 1000.0
    window = service.Window("w" * 24, "desktop", 0, clock.now, clock.now + 60.0, _clock=clock, _limit=180.0)
    window.waiting("accounts.example.com")
    window.saving()
    for bad in (0, -1, -0.01, float("nan"), float("inf"), float("-inf"), True, False, "60", None):
        with pytest.raises(ValueError):
            window.reopen(bad)  # type: ignore[arg-type]
    assert window.state == "saving"
    assert window.reopened is False

    # Cap at the service's window limit (180s).
    clock.now = 1020.0
    assert window.reopen(9999) is True
    assert window.deadline == 1200.0


def test_reopen_reap_respects_new_deadline_and_expires_after_it(tmp_path):
    clock = Clock()
    clock.now = 1000.0
    phase = {"step": "wait1"}

    async def runner(window):
        window.waiting("accounts.example.com")
        while phase["step"] == "wait1":
            await asyncio.sleep(0.01)
        window.saving()
        while phase["step"] == "saving":
            await asyncio.sleep(0.01)
        assert window.reopen(120) is True
        while not window.cancelled.is_set():
            await asyncio.sleep(0.01)

    windows = no_display(Windows(runner, minutes=5, clock=clock))
    app = app_for(windows, tmp_path)
    with TestClient(app) as client:
        window_id = client.post("/logins", json={}, headers=AUTH).json()["id"]
        poll(client, window_id, "waiting")
        phase["step"] = "saving"
        poll(client, window_id, "saving")

        # Advance past the original 5-minute deadline while in saving, then reopen for 120s.
        clock.now += 6 * 60
        phase["step"] = "reopen"
        body = poll(client, window_id, "waiting")
        assert body["reopened"] is True

        # _reap must NOT cancel the reopened window while inside its new 120s deadline.
        clock.now += 60
        assert client.get(f"/logins/{window_id}", headers=AUTH).json()["state"] == "waiting"

        # Once past the new deadline, _reap cancels it and it ends expired.
        clock.now += 61
        assert poll(client, window_id, "expired")["state"] == "expired"


@pytest.mark.parametrize("reopened", [False, True])
def test_reopened_window_cancels_like_plain_waiting_on_cancel_only_and_same_key_start(tmp_path, reopened):
    async def runner(window):
        window.waiting("accounts.example.com")
        if window.params.get("reopen"):
            window.saving()
            assert window.reopen(120) is True
        while not window.cancelled.is_set():
            await asyncio.sleep(0.01)

    def start_params(body):
        return {"key": body.get("account"), "reopen": bool(body.get("reopen"))}

    app = app_for(no_display(Windows(runner, slots=2)), tmp_path, start_params=start_params)
    with TestClient(app) as client:
        # 1. POST /cancel (cancel_only=True) cancels both plain waiting and reopened waiting identically.
        w1 = client.post("/logins", json={"account": "a", "reopen": reopened}, headers=AUTH).json()["id"]
        body1 = poll(client, w1, "waiting")
        assert body1["reopened"] is reopened
        assert client.post(f"/logins/{w1}/cancel", headers=AUTH).status_code == 204
        ended1 = poll(client, w1, "cancelled")
        assert ended1["reopened"] is False

        # 2. DELETE ?cancel_only=1 cancels both identically.
        w2 = client.post("/logins", json={"account": "b", "reopen": reopened}, headers=AUTH).json()["id"]
        body2 = poll(client, w2, "waiting")
        assert body2["reopened"] is reopened
        assert client.delete(f"/logins/{w2}?cancel_only=1", headers=AUTH).status_code == 204
        ended2 = poll(client, w2, "cancelled")
        assert ended2["reopened"] is False

        # 3. Starting a new window for the same key cancels both identically.
        w3 = client.post("/logins", json={"account": "c", "reopen": reopened}, headers=AUTH).json()["id"]
        body3 = poll(client, w3, "waiting")
        assert body3["reopened"] is reopened
        other = client.post("/logins", json={"account": "c", "reopen": False}, headers=AUTH).json()["id"]
        poll(client, other, "waiting")
        ended3 = poll(client, w3, "cancelled")
        assert ended3["reopened"] is False
        assert client.delete(f"/logins/{other}", headers=AUTH).status_code == 204
        poll(client, other, "cancelled")


def test_live_view_refuses_saving_serves_reopened_waiting_and_refuses_second_saving(tmp_path):
    phase = {"step": "wait1"}

    async def vnc_server(reader, writer):
        writer.write(b"RFB 003.008\n")
        await writer.drain()
        try:
            await reader.read(100)
        finally:
            writer.close()

    loop = asyncio.new_event_loop()
    server = loop.run_until_complete(asyncio.start_server(vnc_server, "127.0.0.1", 0))
    port = server.sockets[0].getsockname()[1]
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()

    async def runner(window):
        window.waiting("accounts.example.com")
        while phase["step"] == "wait1":
            await asyncio.sleep(0.01)
        window.saving()
        while phase["step"] == "saving1":
            await asyncio.sleep(0.01)
        assert window.reopen(120) is True
        while phase["step"] == "reopen":
            await asyncio.sleep(0.01)
        window.saving()
        while phase["step"] == "saving2":
            await asyncio.sleep(0.01)
        window.finish("connected")

    try:
        app = app_for(no_display(Windows(runner, vnc_base=port)), tmp_path)
        with TestClient(app) as client:
            started = client.post("/logins", json={}, headers=AUTH).json()
            window_id, token = started["id"], started["view_token"]
            poll(client, window_id, "waiting")

            phase["step"] = "saving1"
            poll(client, window_id, "saving")
            with (
                pytest.raises(WebSocketDisconnect),
                client.websocket_connect(f"/logins/{window_id}/vnc?t={token}"),
            ):
                pass

            phase["step"] = "reopen"
            assert poll(client, window_id, "waiting")["reopened"] is True
            with client.websocket_connect(f"/logins/{window_id}/vnc?t={token}") as ws:
                assert ws.receive_bytes() == b"RFB 003.008\n"

            phase["step"] = "saving2"
            body = poll(client, window_id, "saving")
            assert body["reopened"] is False
            with (
                pytest.raises(WebSocketDisconnect),
                client.websocket_connect(f"/logins/{window_id}/vnc?t={token}"),
            ):
                pass

            phase["step"] = "done"
            poll(client, window_id, "connected")
    finally:
        loop.call_soon_threadsafe(loop.stop)
        thread.join(2)


def test_reopen_after_finish_returns_false_and_keeps_saving():
    clock = Clock()
    clock.now = 1000.0
    window = service.Window("w" * 24, "desktop", 0, clock.now, clock.now + 60.0, _clock=clock, _limit=180.0)
    window.waiting("accounts.example.com")
    window.saving()
    window.finish("connected")
    before_deadline = window.deadline
    assert window.reopen(60) is False
    assert window.state == "saving"
    assert window.reopened is False
    assert window.deadline == before_deadline


def test_reopen_is_synchronized_with_cancel_and_reap():
    clock = Clock()
    clock.now = 1000.0
    reopen_in_clock = threading.Event()
    cancel_done = threading.Event()
    hook_thread_id: list[int] = []

    def hooked_clock() -> float:
        if hook_thread_id and threading.get_ident() == hook_thread_id[0]:
            reopen_in_clock.set()
            # Wait briefly to see if a concurrent cancel can interleave mid-reopen.
            cancel_done.wait(0.05)
        return clock.now

    async def noop_runner(window):
        return None

    windows = no_display(Windows(noop_runner, minutes=5, clock=hooked_clock))

    # Case 1: canceller holds windows._guard first; reopen() must block until cancel finishes and then return False.
    w1 = service.Window("a" * 24, "desktop", 0, 1000.0, 1300.0, _clock=hooked_clock, _limit=300.0)
    w1._guard = windows._guard  # type: ignore[attr-defined]
    w1.waiting("accounts.example.com")
    w1.saving()
    results1: list[bool] = []
    started1 = threading.Event()

    def call_reopen1():
        started1.set()
        results1.append(w1.reopen(60))

    with windows._guard:
        t1 = threading.Thread(target=call_reopen1)
        t1.start()
        assert started1.wait(1.0)
        windows._cancel(w1)
    t1.join(timeout=2.0)
    assert not t1.is_alive()
    assert results1 == [False]
    assert w1.state == "saving" and w1.reopened is False

    # Case 2: reopen() enters first and calls clock(); concurrent _cancel() under _guard must not interleave.
    cancel_fired_inside_clock = {"yes": False}

    def observing_clock() -> float:
        if hook_thread_id and threading.get_ident() == hook_thread_id[0]:
            reopen_in_clock.set()
            cancel_fired_inside_clock["yes"] = cancel_done.wait(0.05)
        return clock.now

    w2 = service.Window("b" * 24, "desktop", 0, 1000.0, 1300.0, _clock=observing_clock, _limit=300.0)
    w2._guard = windows._guard  # type: ignore[attr-defined]
    w2.waiting("accounts.example.com")
    w2.saving()

    def call_reopen2():
        hook_thread_id.append(threading.get_ident())
        w2.reopen(60)

    def call_cancel2():
        assert reopen_in_clock.wait(1.0)
        with windows._guard:
            windows._cancel(w2)
        cancel_done.set()

    t2 = threading.Thread(target=call_reopen2)
    tc2 = threading.Thread(target=call_cancel2)
    t2.start()
    tc2.start()
    t2.join(timeout=2.0)
    tc2.join(timeout=2.0)
    assert not t2.is_alive() and not tc2.is_alive()
    assert cancel_fired_inside_clock["yes"] is False


def test_reopen_bounds_count_and_granted_seconds_independent_of_clock():
    assert service.MAX_REOPENS == 8

    # 1. Sum-of-granted-seconds bound with a clock that never advances.
    clock = Clock()
    clock.now = 1000.0
    window = service.Window("w" * 24, "desktop", 0, clock.now, clock.now + 60.0, _clock=clock, _limit=180.0)
    window.waiting("accounts.example.com")
    window.saving()

    # First reopen: 100s requested out of 180s limit -> granted 100s (charged immediately).
    assert window.reopen(100) is True
    assert window.deadline == 1100.0
    window.saving()  # clock did not advance

    # Second reopen: 100s requested, only 80s remain -> capped at 80s (charged immediately).
    assert window.reopen(100) is True
    assert window.deadline == 1080.0
    window.saving()  # clock still did not advance

    # Granted-seconds sum is now 180s == limit: further reopen is refused.
    assert window.reopen(1) is False
    assert window.state == "saving"
    assert window.reopened is False

    # 2. MAX_REOPENS count bound with a clock that never advances and plenty of seconds remaining.
    window2 = service.Window("x" * 24, "desktop", 0, clock.now, clock.now + 60.0, _clock=clock, _limit=900.0)
    window2.waiting("accounts.example.com")
    window2.saving()
    for _ in range(service.MAX_REOPENS):
        assert window2.reopen(10) is True
        assert window2.deadline == 1010.0
        window2.saving()
    assert window2.reopen(10) is False
    assert window2.state == "saving"
    assert window2.reopened is False


def test_close_all_blocks_reopen_during_shutdown_and_ends_window():
    async def exercise():
        entered_saving = asyncio.Event()
        allow_reopen = asyncio.Event()
        reopen_attempted = asyncio.Event()
        reopen_result: list[bool] = []

        async def runner(window):
            window.waiting("accounts.example.com")
            window.saving()
            entered_saving.set()
            await allow_reopen.wait()
            reopen_result.append(window.reopen(120))
            reopen_attempted.set()
            await asyncio.Event().wait()

        windows = no_display(Windows(runner, save_seconds=0.05))
        window = await windows.start()
        await asyncio.wait_for(entered_saving.wait(), timeout=2)

        orig_close = windows.close

        async def hooked_close(window_id: str, *, cancel_only: bool = False) -> None:
            await orig_close(window_id, cancel_only=cancel_only)
            allow_reopen.set()
            await asyncio.wait_for(reopen_attempted.wait(), timeout=2)

        windows.close = hooked_close  # type: ignore[method-assign]
        await asyncio.wait_for(windows.close_all(), timeout=2)

        assert reopen_result == [False]
        assert window.ended_at is not None
        assert window.state == "cancelled"
        assert window.reopened is False

    asyncio.run(exercise())


def test_window_positional_construction_matches_0_18_0_field_order():
    ev = threading.Event()
    w = service.Window(
        "id-1",
        "desktop",
        0,
        100.0,
        200.0,
        {"k": "v"},
        "acct",
        "waiting",
        "accounts.example.com",
        None,
        {"extra": "1"},
        None,
        None,
        150.0,
        175.0,
        [],
        [],
        None,
        ev,
        "tok-123",
        91,
        5991,
        92,
        5992,
        ("connected", None),
    )
    assert w.saving_at == 150.0
    assert w.ended_at == 175.0
    assert w.cancelled is ev
    assert w.view_token == "tok-123"
    assert w.display_number == 92
    assert w.vnc_number == 5992
    assert w._outcome == ("connected", None)
    assert w.reopened is False


def test_direct_view_state_includes_reopened_flag(tmp_path):
    phase = {"step": "saving"}

    async def runner(window):
        window.waiting("accounts.example.com")
        window.saving()
        while phase["step"] == "saving":
            await asyncio.sleep(0.01)
        assert window.reopen(120) is True
        while phase["step"] == "reopen":
            await asyncio.sleep(0.01)
        window.saving()
        window.finish("connected")

    app = app_for(no_display(Windows(runner)), tmp_path)
    with TestClient(app) as client:
        started = client.post("/logins", json={}, headers=AUTH).json()
        wid, token = started["id"], started["view_token"]
        poll(client, wid, "saving")
        assert client.get(f"/view/{wid}/state?t={token}").json() == {
            "state": "saving",
            "host": "accounts.example.com",
            "reopened": False,
        }
        phase["step"] = "reopen"
        poll(client, wid, "waiting")
        assert client.get(f"/view/{wid}/state?t={token}").json() == {
            "state": "waiting",
            "host": "accounts.example.com",
            "reopened": True,
        }
        phase["step"] = "done"
        poll(client, wid, "connected")
        assert client.get(f"/view/{wid}/state?t={token}").json() == {
            "state": "connected",
            "host": "accounts.example.com",
            "reopened": False,
        }


def test_reopened_resets_to_false_on_every_window_ending(tmp_path):
    clock = Clock()
    clock.now = 1000.0
    mode = {"action": "expire"}

    async def runner(window):
        window.waiting("accounts.example.com")
        window.saving()
        assert window.reopen(60) is True
        if mode["action"] == "finish":
            window.finish("connected")
            return None
        if mode["action"] in ("take", "close_signed_in"):
            return {"cookie": "ok"}
        while not window.cancelled.is_set():
            await asyncio.sleep(0.01)
        return None

    app = app_for(no_display(Windows(runner, minutes=5, clock=clock)), tmp_path)
    with TestClient(app) as client:
        # 1. Expired
        mode["action"] = "expire"
        wid = client.post("/logins", json={}, headers=AUTH).json()["id"]
        assert poll(client, wid, "waiting")["reopened"] is True
        clock.now += 61
        assert poll(client, wid, "expired")["reopened"] is False

        # 2. Cancelled (forced DELETE)
        mode["action"] = "cancel"
        wid = client.post("/logins", json={}, headers=AUTH).json()["id"]
        assert poll(client, wid, "waiting")["reopened"] is True
        assert client.delete(f"/logins/{wid}", headers=AUTH).status_code == 204
        assert poll(client, wid, "cancelled")["reopened"] is False

        # 3. Finished (runner finish())
        mode["action"] = "finish"
        wid = client.post("/logins", json={}, headers=AUTH).json()["id"]
        assert poll(client, wid, "connected")["reopened"] is False

        # 4. Taken (POST /result -> closed)
        mode["action"] = "take"
        wid = client.post("/logins", json={}, headers=AUTH).json()["id"]
        assert poll(client, wid, "signed_in")["reopened"] is False
        assert client.post(f"/logins/{wid}/result", headers=AUTH).status_code == 200
        assert client.get(f"/logins/{wid}", headers=AUTH).json()["state"] == "closed"
        assert client.get(f"/logins/{wid}", headers=AUTH).json()["reopened"] is False

        # 5. Closed (DELETE on signed_in -> closed)
        mode["action"] = "close_signed_in"
        wid = client.post("/logins", json={}, headers=AUTH).json()["id"]
        assert poll(client, wid, "signed_in")["reopened"] is False
        assert client.delete(f"/logins/{wid}", headers=AUTH).status_code == 204
        assert client.get(f"/logins/{wid}", headers=AUTH).json()["state"] == "closed"
        assert client.get(f"/logins/{wid}", headers=AUTH).json()["reopened"] is False


# ---------------------------------------------------------------------------
# Slice 1: Shutdown/lifecycle guards, bounded save deadlines, cancel_window,
# release flushing, and display env/cancellation hardening
# ---------------------------------------------------------------------------


def test_start_after_close_all_raises_busy_and_spawns_nothing():
    started: list[str] = []

    async def runner(window):
        started.append(window.id)
        window.waiting("accounts.example.com")
        await asyncio.Event().wait()

    async def exercise():
        windows = no_display(Windows(runner, slots=2))
        await windows.close_all()
        with pytest.raises(service.Busy):
            await windows.start()
        assert started == []
        assert windows._windows == {}

    asyncio.run(exercise())


def test_waiting_and_saving_are_noops_after_cancelled_ended_or_shutting_down():
    w1 = service.Window("w1" + "0" * 22, "desktop", 0, 0.0, 60.0)
    w1.cancelled.set()
    w1.waiting("accounts.example.com")
    assert w1.state == "starting" and w1.host == ""
    w1.saving()
    assert w1.state == "starting" and w1.saving_at is None

    w2 = service.Window("w2" + "0" * 22, "desktop", 0, 0.0, 60.0)
    w2.ended_at = 10.0
    w2.waiting("accounts.example.com")
    assert w2.state == "starting" and w2.host == ""
    w2.saving()
    assert w2.state == "starting" and w2.saving_at is None

    w3 = service.Window("w3" + "0" * 22, "desktop", 0, 0.0, 60.0)
    w3._shutting_down.set()
    w3.waiting("accounts.example.com")
    assert w3.state == "starting" and w3.host == ""
    w3.saving()
    assert w3.state == "starting" and w3.saving_at is None

    w4 = service.Window("w4" + "0" * 22, "desktop", 0, 0.0, 60.0)
    w4.finish("connected")
    w4.waiting("accounts.example.com")
    assert w4.state == "starting" and w4.host == ""
    w4.saving()
    assert w4.state == "starting" and w4.saving_at is None


@pytest.mark.parametrize("frozen_clock", [False, True])
def test_close_all_enforces_saving_deadline_while_another_window_is_slow_to_close(frozen_clock):
    async def exercise():
        saving_entered = asyncio.Event()
        slow_waiting = asyncio.Event()
        saving_cancelled_at: list[float] = []

        async def runner(window):
            if window.params.get("role") == "saving":
                window.waiting("accounts.example.com")
                window.saving()
                saving_entered.set()
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    saving_cancelled_at.append(time.monotonic())
                    raise
            else:
                window.waiting("accounts.example.com")
                slow_waiting.set()
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    await asyncio.sleep(0.35)
                    raise

        clock = (lambda: 1000.0) if frozen_clock else time.monotonic
        windows = no_display(Windows(runner, slots=2, save_seconds=0.08, clock=clock))
        # Start slow non-saving window FIRST so sequential close() would block on it before checking saving!
        await windows.start(params={"role": "slow"})
        await asyncio.wait_for(slow_waiting.wait(), timeout=2)
        saving_w = await windows.start(params={"role": "saving"})
        await asyncio.wait_for(saving_entered.wait(), timeout=2)
        assert saving_w.saving_at is not None

        t0 = time.monotonic()
        await asyncio.wait_for(windows.close_all(), timeout=3)
        assert len(saving_cancelled_at) == 1
        # Must be cancelled near saving_at + save_seconds (0.08s), NOT delayed by slow window's 0.35s close!
        assert saving_cancelled_at[0] - t0 < 0.25

    asyncio.run(exercise())


def test_cancel_window_keep_reopened_preserves_saving_and_reopened_atomically():
    async def exercise():
        closed_ids: list[tuple[str, bool]] = []

        class SubWindows(Windows):
            async def close(self, window_id: str, *, cancel_only: bool = False) -> None:
                closed_ids.append((window_id, cancel_only))
                await super().close(window_id, cancel_only=cancel_only)

        windows = no_display(SubWindows(waiting_until({}), slots=3, save_seconds=0.05))
        w_saving = await windows.start()
        w_reopened = await windows.start()
        w_waiting = await windows.start()
        for w in (w_saving, w_reopened, w_waiting):
            for _ in range(100):
                if w.state == "waiting":
                    break
                await asyncio.sleep(0.01)

        w_saving.saving()
        w_reopened.saving()
        assert w_reopened.reopen(60) is True

        await service.cancel_window(windows, w_saving.id, keep_reopened=True)
        await service.cancel_window(windows, w_reopened.id, keep_reopened=True)
        assert not w_saving.cancelled.is_set()
        assert not w_reopened.cancelled.is_set()
        # Neither saving nor reopened should even call close() when skipped.
        assert closed_ids == []

        await service.cancel_window(windows, w_waiting.id, keep_reopened=True)
        assert w_waiting.cancelled.is_set()
        assert closed_ids == [(w_waiting.id, True)]

        await windows.close_all()

    asyncio.run(exercise())


def test_repeated_take_with_receipt_flushes_queued_releases():
    clock = Clock()
    clock.now = 1000.0
    released: list[str] = []

    async def exercise():
        async def runner(window):
            window.waiting("accounts.example.com")
            return {"cookie": "synthetic-session"}

        windows = no_display(Windows(runner, slots=2, clock=clock, on_window_release=released.append))
        w2 = await windows.start()
        for _ in range(100):
            if w2.state == "signed_in":
                break
            await asyncio.sleep(0.01)

        # Advance near w2's RESULT_TTL, then sign in and take w1 with a receipt.
        clock.now += service.RESULT_TTL - 5
        w1 = await windows.start()
        for _ in range(100):
            if w1.state == "signed_in":
                break
            await asyncio.sleep(0.01)

        receipt = "r" * 32
        assert windows.take_with_receipt(w1.id, receipt) == {"cookie": "synthetic-session"}

        # Advance past w2's RESULT_TTL while w1's receipt (RECEIPT_TTL=30) is still valid.
        clock.now += 6
        assert released == []

        # Repeated take_with_receipt hit on w1 must flush w2's queued release outside _guard!
        assert windows.take_with_receipt(w1.id, receipt) == {"cookie": "synthetic-session"}
        assert w2.id in released
        await windows.close_all()

    asyncio.run(exercise())


def test_start_display_scrubs_secret_env_vars(tmp_path, monkeypatch):
    env_dump = tmp_path / "env.json"
    xvnc = tmp_path / "Xvnc"
    xvnc.write_text(
        f"#!{sys.executable}\nimport json, os, pathlib, socket, sys, time\n"
        f"pathlib.Path({str(env_dump)!r}).write_text(json.dumps(dict(os.environ)))\n"
        f"x_dir = pathlib.Path({str(tmp_path / '.X11-unix')!r}); x_dir.mkdir(parents=True, exist_ok=True)\n"
        "display_num = sys.argv[1].lstrip(':')\n"
        "(x_dir / f'X{display_num}').touch()\n"
        "port = int(sys.argv[sys.argv.index('-rfbport') + 1])\n"
        "s = socket.socket(); s.bind(('127.0.0.1', port)); s.listen(); time.sleep(30)\n"
    )
    xvnc.chmod(0o755)
    monkeypatch.setattr(Windows, "x_tmp", tmp_path)
    monkeypatch.setenv("SYNTHETIC_API_SECRET", "top-secret-value")
    monkeypatch.setenv("XAUTHORITY", "/tmp/synthetic-xauth")

    windows = Windows(waiting_until({}), xvnc=str(xvnc), vnc_base=free_port())
    window = service.Window("w" * 24, "desktop", 0, 0.0, 10.0)
    try:
        windows.start_display(window)
        captured = json.loads(env_dump.read_text())
        assert "SYNTHETIC_API_SECRET" not in captured
        assert "XAUTHORITY" not in captured
        assert "PATH" in captured
    finally:
        windows.stop_display(window)


def test_borrowed_display_preserves_xauthority_while_scrubbing_secrets(tmp_path, monkeypatch):
    env_dump = tmp_path / "x11vnc-env.json"
    x11vnc = tmp_path / "x11vnc"
    x11vnc.write_text(
        f"#!{sys.executable}\nimport json, os, pathlib, socket, sys, time\n"
        f"pathlib.Path({str(env_dump)!r}).write_text(json.dumps(dict(os.environ)))\n"
        "port = int(sys.argv[sys.argv.index('-rfbport') + 1])\n"
        "s = socket.socket(); s.bind(('127.0.0.1', port)); s.listen(); time.sleep(30)\n"
    )
    x11vnc.chmod(0o755)
    monkeypatch.setenv("SYNTHETIC_API_SECRET", "top-secret-value")
    monkeypatch.setenv("XAUTHORITY", "/tmp/borrowed-display.auth")

    windows = Windows(waiting_until({}), display=":99", x11vnc=str(x11vnc), xvnc=None, vnc_base=free_port())
    window = service.Window("w" * 24, "desktop", 0, 0.0, 10.0)
    try:
        windows.start_display(window)
        captured = json.loads(env_dump.read_text())
        assert captured.get("XAUTHORITY") == "/tmp/borrowed-display.auth"
        assert "SYNTHETIC_API_SECRET" not in captured
        assert "PATH" in captured
    finally:
        windows.stop_display(window)


def test_start_display_aborts_promptly_as_cancelled_when_window_cancelled(tmp_path, monkeypatch):
    # Fake Xvnc that stays alive but never creates its X11 socket/port.
    xvnc = tmp_path / "Xvnc"
    xvnc.write_text(f"#!{sys.executable}\nimport time; time.sleep(30)\n")
    xvnc.chmod(0o755)
    monkeypatch.setattr(Windows, "x_tmp", tmp_path)

    async def exercise():
        windows = Windows(waiting_until({}), xvnc=str(xvnc), vnc_base=free_port())
        windows.ready_wait = 10.0

        async def cancel_soon():
            while not windows._windows:
                await asyncio.sleep(0.01)
            w = next(iter(windows._windows.values()))
            await asyncio.sleep(0.05)
            w.cancelled.set()

        t0 = time.monotonic()
        canceller = asyncio.create_task(cancel_soon())
        window = await windows.start()
        await canceller
        elapsed = time.monotonic() - t0

        assert elapsed < 2.0
        assert window.state == "cancelled"
        assert window.error is None
        assert window.procs == []

    asyncio.run(exercise())
