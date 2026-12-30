"""The MCP server's client against a real login service (uvicorn on loopback): the API with its bearer, the
one-time hand-over, noVNC's files, the live view, and refusals of anything that is not the service's own path."""

from __future__ import annotations

import asyncio
import socket
import threading
import time

import pytest
import uvicorn
from starlette.applications import Starlette
from starlette.routing import WebSocketRoute
from starlette.testclient import TestClient

from signin_window.client import LoginBusy, LoginClient, LoginUnavailable
from signin_window.service import Windows, build_app

TOKEN = "c" * 40


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture
def vnc_port():
    """A stand-in VNC server for window 0: greets, then echoes."""

    async def serve(reader, writer):
        writer.write(b"RFB 003.008\n")
        await writer.drain()
        while data := await reader.read(100):
            writer.write(data)
            await writer.drain()

    loop = asyncio.new_event_loop()
    server = loop.run_until_complete(asyncio.start_server(serve, "127.0.0.1", 0))
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    yield server.sockets[0].getsockname()[1]
    loop.call_soon_threadsafe(loop.stop)
    thread.join(2)


@pytest.fixture
def service(tmp_path, vnc_port):
    release: dict = {}

    async def runner(window):
        window.waiting("accounts.example.com")
        while not release.get("go"):
            await asyncio.sleep(0.01)
        return {"site": window.params.get("site"), "cookies": [{"name": "sid", "value": "s"}]}

    windows = Windows(runner, slots=1, vnc_base=vnc_port)
    windows.start_display = lambda window: None
    windows.stop_display = lambda window: window.procs.clear()
    (tmp_path / "vnc.html").write_text("<html><head></head></html>")

    def start_params(body):
        return {"site": str(body.get("site", ""))}

    app = build_app(windows, token=TOKEN, novnc_dir=tmp_path, start_params=start_params)
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(200):
        if server.started:
            break
        time.sleep(0.02)
    yield f"http://127.0.0.1:{port}", release
    server.should_exit = True
    thread.join(5)


def wait_for(client: LoginClient, window_id: str, state: str) -> dict:
    for _ in range(300):
        body = client.state(window_id)
        if body["state"] == state:
            return body
        time.sleep(0.01)
    raise AssertionError(body)


def test_a_window_from_start_to_hand_over(service):
    url, release = service
    client = LoginClient(url, TOKEN)
    window = client.start("phone", site="example.de")
    assert window["layout"] == "phone" and window["view_token"]
    assert wait_for(client, window["id"], "waiting")["host"] == "accounts.example.com"
    with pytest.raises(LoginBusy):
        client.start()
    assert client.result(window["id"]) is None  # not signed in yet
    release["go"] = True
    wait_for(client, window["id"], "signed_in")
    assert client.result(window["id"]) == {"site": "example.de", "cookies": [{"name": "sid", "value": "s"}]}
    assert client.result(window["id"]) is None  # once only
    assert client.state("x" * 20) == {"state": "unknown"}


def test_close_cancels_a_window(service):
    url, _ = service
    client = LoginClient(url, TOKEN)
    window = client.start()
    wait_for(client, window["id"], "waiting")
    client.close(window["id"])
    wait_for(client, window["id"], "cancelled")


def test_the_token_can_come_from_a_file_read_on_every_call(service, tmp_path):
    url, _ = service
    token_file = tmp_path / "token"
    token_file.write_text(TOKEN + "\n")
    client = LoginClient(url, token_file=token_file)
    assert client.state("x" * 20) == {"state": "unknown"}
    token_file.write_text("w" * 40)
    with pytest.raises(LoginUnavailable):
        client.state("x" * 20)  # 401
    token_file.unlink()
    with pytest.raises(LoginUnavailable):
        client.state("x" * 20)


def test_a_wrong_bearer_or_no_service_is_unavailable(service):
    url, _ = service
    with pytest.raises(LoginUnavailable):
        LoginClient(url, "w" * 40).start()
    with pytest.raises(LoginUnavailable):
        LoginClient(f"http://127.0.0.1:{free_port()}", TOKEN).start()


def test_only_valid_ids_and_novnc_paths_are_asked_for(service):
    url, _ = service
    client = LoginClient(url, TOKEN)
    for bad in ("../health", "a/b", "short", ""):
        with pytest.raises(LoginUnavailable):
            client.state(bad)
    for bad in ("../logins", ".hidden", "a/../b", "/etc/passwd", "a" * 100):
        assert client.static(bad)[0] == 404
    status, body, content_type = client.static("vnc.html")
    assert status == 200 and b"<head>" in body and content_type.startswith("text/html")


def test_the_client_needs_one_token_and_an_http_url():
    with pytest.raises(ValueError):
        LoginClient("http://login:8080")
    with pytest.raises(ValueError):
        LoginClient("http://login:8080", "t", token_file="/x")
    with pytest.raises(ValueError):
        LoginClient("file:///etc", "t")


def test_the_bridge_relays_a_persons_viewer_to_the_window(service):
    url, _ = service
    client = LoginClient(url, TOKEN)
    window = client.start()
    wait_for(client, window["id"], "waiting")

    async def viewer(ws):
        await ws.accept()
        await client.bridge(window["id"], window["view_token"], ws)

    person = TestClient(Starlette(routes=[WebSocketRoute("/vnc", viewer)]))
    with person.websocket_connect("/vnc") as ws:
        assert ws.receive_bytes() == b"RFB 003.008\n"
        ws.send_bytes(b"hello")
        assert ws.receive_bytes() == b"hello"


def test_the_bridge_disables_websocket_permessage_deflate(monkeypatch):
    import asyncio
    from contextlib import asynccontextmanager

    import websockets.asyncio.client as ws_client

    seen_kwargs: list[dict] = []

    @asynccontextmanager
    async def fake_connect(_url, **kwargs):
        seen_kwargs.append(kwargs)
        raise OSError("stop")
        yield  # pragma: no cover

    monkeypatch.setattr(ws_client, "connect", fake_connect)
    client = LoginClient("http://127.0.0.1:8080", TOKEN)
    asyncio.run(client.bridge("a" * 24, "b" * 32, object()))
    assert seen_kwargs and seen_kwargs[0]["compression"] is None


def test_request_calls_a_consumers_own_route_with_the_bearer(tmp_path):
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    async def refresh(request):
        return JSONResponse({"refreshed": request.path_params["account"]})

    windows = Windows(lambda window: None)
    app = build_app(windows, token=TOKEN, novnc_dir=tmp_path, routes=[Route("/accounts/{account}/refresh", refresh,
                                                                            methods=["POST"])])  # fmt: skip
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(200):
            if server.started:
                break
            time.sleep(0.02)
        client = LoginClient(f"http://127.0.0.1:{port}", TOKEN)
        assert client.request("POST", "/accounts/jane/refresh") == (200, {"refreshed": "jane"})
        assert LoginClient(f"http://127.0.0.1:{port}", "w" * 40).request("POST", "/accounts/jane/refresh")[0] == 401
        for bad in ("accounts/x", "/a/../b", "//evil.example/x"):
            with pytest.raises(LoginUnavailable):
                client.request("GET", bad)
    finally:
        server.should_exit = True
        thread.join(5)


def test_download_fetches_binary_with_bearer_size_cap_and_no_redirects(tmp_path):
    from starlette.responses import RedirectResponse, Response
    from starlette.routing import Route

    payload = b"%PDF-1.4\nhello-binary\x00\xff"

    async def get_file(request):
        fid = request.path_params["fid"]
        if fid == "ok":
            return Response(content=payload, media_type="application/pdf")
        if fid == "redir":
            return RedirectResponse("http://evil.invalid/steal", status_code=302)
        return Response(status_code=404)

    windows = Windows(lambda window: None)
    app = build_app(windows, token=TOKEN, novnc_dir=tmp_path, routes=[Route("/files/{fid}", get_file, methods=["GET"])])
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(200):
            if server.started:
                break
            time.sleep(0.02)
        client = LoginClient(f"http://127.0.0.1:{port}", TOKEN)
        assert client.download("/files/ok") == payload
        with pytest.raises(LoginUnavailable, match="too large"):
            client.download("/files/ok", max_bytes=4)
        with pytest.raises(LoginUnavailable, match="download 302"):
            client.download("/files/redir")
        with pytest.raises(LoginUnavailable, match="download 404"):
            client.download("/files/missing")
        with pytest.raises(LoginUnavailable, match="download 401"):
            LoginClient(f"http://127.0.0.1:{port}", "w" * 40).download("/files/ok")
        for bad in ("files/ok", "/files/../ok", "//evil.example/ok"):
            with pytest.raises(LoginUnavailable, match="bad path"):
                client.download(bad)
    finally:
        server.should_exit = True
        thread.join(5)


@pytest.mark.parametrize("env_keys", [("HTTP_PROXY", "HTTPS_PROXY"), ("http_proxy", "https_proxy")])
def test_login_client_ignores_ambient_proxies_by_default_and_honors_trust_env(service, monkeypatch, env_keys):
    url, _ = service
    for key in (
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
        "REQUEST_METHOD",
    ):
        monkeypatch.delenv(key, raising=False)
    for key in env_keys:
        monkeypatch.setenv(key, "http://127.0.0.1:1")

    assert LoginClient(url, TOKEN).state("x" * 20) == {"state": "unknown"}
    with pytest.raises(LoginUnavailable):
        LoginClient(url, TOKEN, trust_env=True).state("x" * 20)


def test_bridge_proxy_handling_across_websockets_signatures(monkeypatch):
    from contextlib import asynccontextmanager

    import websockets.asyncio.client as ws_client

    seen_modern: list[dict] = []

    @asynccontextmanager
    async def modern_connect(
        _url,
        *,
        additional_headers=None,
        subprotocols=None,
        max_size=None,
        compression=None,
        proxy=True,
    ):
        seen_modern.append({"proxy": proxy, "compression": compression})
        raise OSError("stop")
        yield  # pragma: no cover

    monkeypatch.setattr(ws_client, "connect", modern_connect)
    asyncio.run(LoginClient("http://127.0.0.1:8080", TOKEN).bridge("a" * 24, "b" * 32, object()))
    asyncio.run(LoginClient("http://127.0.0.1:8080", TOKEN, trust_env=True).bridge("a" * 24, "b" * 32, object()))
    assert seen_modern == [
        {"proxy": None, "compression": None},
        {"proxy": True, "compression": None},
    ]

    seen_legacy: list[dict] = []

    @asynccontextmanager
    async def legacy_connect(
        _url,
        *,
        additional_headers=None,
        subprotocols=None,
        max_size=None,
        compression=None,
    ):
        seen_legacy.append({"compression": compression})
        raise OSError("stop")
        yield  # pragma: no cover

    monkeypatch.setattr(ws_client, "connect", legacy_connect)
    asyncio.run(LoginClient("http://127.0.0.1:8080", TOKEN).bridge("a" * 24, "b" * 32, object()))
    assert seen_legacy == [{"compression": None}]
