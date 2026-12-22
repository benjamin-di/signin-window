"""Static boundaries of the package. The person does every step of a sign-in: nothing here automates a page. Only the
client talks to the network, and only to the login service. The paste add-on keeps nothing."""

from __future__ import annotations

import ast
import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "signin_window"
PYTHON = sorted(p for p in SRC.rglob("*.py") if "automation" not in p.relative_to(SRC).parts)
# Modules that open connections (urllib.parse, say, only parses).
NETWORK = ("urllib.request", "http.client", "httpx", "httpx2", "requests", "aiohttp", "socket", "websockets")


def imports(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            names |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module)
    return names


def network(names: set[str]) -> set[str]:
    return {name for name in names if any(name == m or name.startswith(m + ".") for m in NETWORK)}


def test_nothing_clicks_types_or_fills_a_page():
    automation = re.compile(
        r"\.(click|dblclick|fill|type|press|check|select_option|set_input_files|tap)\(|keyboard\.|mouse\."
    )
    for path in PYTHON:
        assert not automation.search(path.read_text()), path.name


def test_human_apis_do_not_import_optional_automation():
    for path in PYTHON:
        assert not any("automation" in name for name in imports(path)), path.name
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level:
                assert not (node.module or "").startswith("automation"), path.name


def test_only_the_client_reaches_the_network():
    for path in PYTHON:
        found = network(imports(path))
        if path.name == "client.py":
            assert found <= {"urllib.request", "http.client", "websockets.asyncio.client", "websockets.exceptions"}, (
                found
            )
        elif path.name == "delegation.py":  # optional fixed issuer/resource OAuth protocol requests
            assert found <= {"httpx2"}, found
        elif path.name == "service.py":  # its own VNC servers' ports on loopback
            assert found <= {"socket"}, found
            hosts = re.findall(r"\.(?:bind|connect_ex|open_connection)\(\(?([^,)]*)", path.read_text())
            assert hosts and set(hosts) == {'"127.0.0.1"'}, hosts
        else:
            assert not found, (path.name, found)


def test_the_paste_add_on_types_without_logging_or_keeping_the_text():
    source = (SRC / "static" / "paste.js").read_text()
    assert 'import UI from "./app/ui.js"' in source  # the same UI singleton vnc.html loads
    for leak in ("console.", "localStorage", "sessionStorage", "fetch(", "XMLHttpRequest", "sendBeacon", "indexedDB"):
        assert leak not in source, leak
    keydown = source[source.index('addEventListener("keydown"') : source.index('addEventListener("paste"')]
    assert "stopPropagation()" in keydown and "preventDefault()" not in keydown  # the browser must still paste


def test_only_optional_identity_modules_import_identity_protocol_client():
    for path in PYTHON:
        identity = {name for name in imports(path) if name.startswith("authlib")}
        assert not identity or path.name in {"oidc.py", "delegation.py"}, (path.name, identity)
    assert "authlib.integrations.starlette_client" in imports(SRC / "oidc.py")


def test_the_vnc_server_listens_on_loopback_only_without_a_password_prompt():
    from signin_window.service import _xvnc_args

    service = (SRC / "service.py").read_text()
    assert '"-localhost"' in service and '"-nolisten", "tcp"' in service
    xvnc = _xvnc_args("Xvnc", ":90", 1280, 900, 5990)
    assert "-localhost" in xvnc and "-UseIPv6=0" in xvnc
    assert "-nolisten" in xvnc and xvnc[xvnc.index("-nolisten") + 1] == "tcp"
    assert "-SecurityTypes" in xvnc and xvnc[xvnc.index("-SecurityTypes") + 1] == "None"
    assert "-AlwaysShared" in xvnc and "-AcceptSetDesktopSize=0" in xvnc
    for flag in ("-AcceptCutText=0", "-SendCutText=0", "-SendPrimary=0", "-SetPrimary=0", "-AllowOverride="):
        assert flag in xvnc
    assert "-desktop" in xvnc and xvnc[xvnc.index("-desktop") + 1] == "Sign in"
