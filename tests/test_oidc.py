"""Optional web authentication with real protocol verification and durable private sessions."""

import base64
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from oidc_provider import Provider
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from signin_window.connections import PageIdentity
from signin_window.oidc import BrowserAuth, BrowserStore, OIDCConfig


def path(url):
    p = urlsplit(url)
    return p.path + ("?" + p.query if p.query else "")


@pytest.fixture
def system(tmp_path):
    provider = Provider()
    config = OIDCConfig(
        provider.issuer, "example-app", "https://app.example.com", tmp_path / "browser", required_group="example-users"
    )
    auth = BrowserAuth(config, transport=provider.transport())

    async def status(request):
        who = auth.identity(request)
        return JSONResponse(who or {}, status_code=200 if who else 401)

    app = auth.middleware(Starlette(routes=[*auth.routes(), Route("/connections/status", status)]))
    with TestClient(app, base_url=config.public_url, follow_redirects=False) as client:
        yield auth, provider, client


def sign_in(provider, client, suffix=""):
    response = client.get("/connections/login" + suffix)
    assert response.status_code == 302, response.text
    return client.get(path(provider.authorize(response.headers["location"])))


def test_real_pkce_claims_and_opaque_cookie_without_provider_tokens(system):
    auth, provider, client = system
    assert sign_in(provider, client).status_code == 303
    response = client.get("/connections/status")
    assert response.json()["claims"] == {"person_id": "first"}
    assert response.json()["issuer"] == provider.issuer and response.json()["sub"] == "subject-one"
    # The provider authenticated the person just now, so this sign-in already counts as a fresh confirmation.
    assert response.json()["reauthenticated_at"] == response.json()["auth_time"]
    assert response.headers["cache-control"] == "no-store"
    cookie = client.cookies[auth.cookie]
    assert len(cookie) == 43 and "subject-one" not in cookie
    data = auth.store.load(cookie)
    assert all(
        secret not in str(data)
        for secret in (
            "synthetic-access-token",
            "synthetic-refresh-token",
            "private-provider-value",
            "code_verifier",
            "nonce",
        )
    )
    assert auth.store.path.stat().st_mode & 0o077 == 0


@pytest.mark.parametrize(
    ("claims", "expected"),
    [
        ({"display_name": "Example"}, "Example"),
        ({}, "Example One"),
        ({"display_name": ""}, "Example One"),
        ({"display_name": " \n\u202eExample\x00 "}, "Example"),
        ({"display_name": "x" * 200}, "x" * 100),
        ({"display_name": None, "name": None}, None),
        ({"name": "Your account"}, None),
        ({"display_name": ["untrusted"]}, "Example One"),
    ],
)
def test_display_label_is_optional_bounded_and_display_only(system, claims, expected):
    auth, provider, client = system
    provider.tamper.update(claims)
    assert sign_in(provider, client).status_code == 303
    identity = client.get("/connections/status").json()
    assert identity["label"] == expected
    assert identity["sub"] == "subject-one"
    assert identity["claims"] == {"person_id": "first"}
    assert auth.store.load(client.cookies[auth.cookie])["label"] == expected


def test_display_label_claim_can_be_configured(system):
    auth, provider, client = system
    auth.config = replace(auth.config, label_claim="short_name")
    provider.tamper.update(short_name="Short", display_name="Other")
    assert sign_in(provider, client).status_code == 303
    assert client.get("/connections/status").json()["label"] == "Short"
    with pytest.raises(ValueError, match="display label claim"):
        replace(auth.config, label_claim="bad claim")


def test_verified_missing_group_notifies_host_without_authorizing(system):
    auth, provider, client = system
    observed = []
    auth.on_group_refused = observed.append
    provider.tamper.update(groups=[])
    assert sign_in(provider, client).status_code == 403
    assert client.get("/connections/status").status_code == 401
    assert observed == [
        {
            "issuer": provider.issuer,
            "sub": "subject-one",
            "groups": [],
            "claims": {"person_id": "first"},
        }
    ]
    assert "synthetic-access-token" not in str(observed)


@pytest.mark.parametrize("tamper", [{"iss": "https://other.example.com"}, {"exp": 1}, {"sub": ""}, {"groups": "bad"}])
def test_invalid_identity_never_notifies_group_removal(system, tamper):
    auth, provider, client = system
    observed = []
    auth.on_group_refused = observed.append
    provider.tamper.update({"groups": [], **tamper})
    assert sign_in(provider, client).status_code == 403
    assert observed == []


def test_group_refusal_callback_failure_stays_closed(system):
    auth, provider, client = system

    def fail(identity):
        raise ValueError("synthetic host refusal")

    auth.on_group_refused = fail
    provider.tamper.update(groups=[])
    assert sign_in(provider, client).status_code == 403
    assert client.get("/connections/status").status_code == 401


def test_new_sign_in_notifies_host_once_with_verified_identity(system):
    auth, provider, client = system
    observed = []
    auth.on_sign_in = observed.append
    provider.tamper.update(display_name="Example")
    assert sign_in(provider, client).status_code == 303
    assert len(observed) == 1
    assert observed[0]["sub"] == "subject-one"
    assert observed[0]["label"] == "Example"
    assert observed[0]["claims"] == {"person_id": "first"}
    assert "synthetic-access-token" not in str(observed)
    assert client.get("/connections/status").status_code == 200
    assert len(observed) == 1
    provider.tamper.update(groups=[])
    assert sign_in(provider, client).status_code == 403
    assert len(observed) == 1


def test_host_sign_in_refusal_never_saves_the_new_identity(system):
    auth, provider, client = system
    assert sign_in(provider, client).status_code == 303

    def fail(identity):
        raise ValueError("synthetic host refusal")

    auth.on_sign_in = fail
    assert sign_in(provider, client).status_code == 403
    assert client.get("/connections/status").status_code == 401


@pytest.mark.parametrize(
    "tamper",
    [
        {"nonce": "wrong"},
        {"aud": "wrong"},
        {"iss": "https://other.example.com"},
        {"exp": 1},
        {"groups": []},
        {"groups": "example-users"},
    ],
)
def test_invalid_signed_claims_never_authorize(system, tamper):
    _, provider, client = system
    provider.tamper = tamper
    assert sign_in(provider, client).status_code == 403
    assert client.get("/connections/status").status_code == 401


def test_callback_requires_the_same_browser_and_can_only_be_used_once(system):
    auth, provider, client = system
    response = client.get("/connections/login")
    callback = path(provider.authorize(response.headers["location"]))
    before = dict(client.cookies)
    client.cookies.clear()
    assert client.get(callback).status_code == 403
    client.cookies.set(auth.cookie, before[auth.cookie], domain="app.example.com", path="/")
    assert client.get(callback).status_code == 303
    assert client.cookies[auth.cookie] != before[auth.cookie]
    assert client.get(callback).status_code == 403


def test_callback_consumption_is_atomic_across_workers(tmp_path):
    first, second = BrowserStore(tmp_path / "browser"), BrowserStore(tmp_path / "browser")
    sid = secrets.token_urlsafe(32)
    first.save(sid, {"pending": True})
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda store: store.consume(sid), [first, second]))
    assert sorted(results) == [False, True]


def test_logout_and_expiry_remove_cookie_authority(system):
    auth, provider, client = system
    assert sign_in(provider, client).status_code == 303
    assert client.post("/connections/logout", headers={"origin": "https://other.example.com"}).status_code == 403
    assert (
        client.post("/connections/logout", headers=[("origin", auth.origin), ("origin", auth.origin)]).status_code
        == 403
    )
    signed_out = client.post("/connections/logout", headers={"origin": auth.origin})
    assert signed_out.status_code == 200 and 'href="/connections/login"' in signed_out.text
    assert client.get("/connections/status").status_code == 401
    assert sign_in(provider, client).status_code == 303
    auth.store.clock = lambda: time.time() + auth.config.session_max_age + 1
    assert client.get("/connections/status").status_code == 401


def test_forged_headers_never_establish_identity(system):
    _, _, client = system
    assert (
        client.get(
            "/connections/status", headers={"X-Authenticated-User": "first", "Authorization": "Bearer fake"}
        ).status_code
        == 401
    )


@pytest.mark.parametrize(
    "destination", ["https://other.example.com", "//other.example.com", "/connections/logout", "/connect/short"]
)
def test_open_redirects_are_refused(system, destination):
    _, provider, client = system
    assert sign_in(provider, client, "?next=" + destination).headers["location"] == "/connections/"


def test_allowed_attempt_destination_and_fresh_owner_confirmation(system):
    _, provider, client = system
    destination = "/connect/" + "a" * 32
    response = client.get("/connections/login?reauth=1&next=" + destination)
    assert "prompt=login" in response.headers["location"] and "max_age=0" in response.headers["location"]
    assert client.get(path(provider.authorize(response.headers["location"]))).headers["location"] == destination
    identity = client.get("/connections/status").json()
    assert identity["reauthenticated_at"] >= time.time() - 10
    assert identity["auth_time"] >= time.time() - 10


@pytest.mark.parametrize("authenticated", [None, 1, True, "now"])
def test_step_up_requires_fresh_verified_auth_time(system, authenticated):
    _, provider, client = system
    provider.tamper = {"auth_time": authenticated}
    assert sign_in(provider, client, "?reauth=1").status_code == 403


def test_configuration_refuses_unsafe_origins_and_state_storage(tmp_path):
    config = OIDCConfig("https://identity.example.com", "example", "https://app.example.com", tmp_path / "state")
    for url in [
        "http://app.example.com",
        "https://user:pw@example.com/",
        "https://app.example.com/?next=x",
        "https://app.example.com/../other",
        "https://app.example.com/#fragment",
    ]:
        with pytest.raises(ValueError):
            replace(config, public_url=url)
    with pytest.raises(ValueError):
        replace(config, cookie_name="shared-cookie")
    (tmp_path / "wide").mkdir(mode=0o755)
    (tmp_path / "wide").chmod(0o755)  # Exercise an unsafe directory even under a private export umask.
    with pytest.raises(ValueError):
        BrowserStore(tmp_path / "wide")
    (tmp_path / "link").symlink_to(tmp_path / "wide", target_is_directory=True)
    with pytest.raises(ValueError):
        BrowserStore(tmp_path / "link")


def test_identity_failure_does_not_leak_protocol_values(system, caplog):
    _, provider, client = system
    provider.tamper = {"aud": "wrong-client"}
    response = sign_in(provider, client)
    assert response.status_code == 403
    assert "synthetic-access-token" not in response.text + caplog.text
    assert "Back to Connections" in response.text


def test_connection_pages_allow_only_the_reviewed_enhancement_script(system):
    from signin_window.connections import SCRIPT_SOURCE

    _, _, client = system
    response = client.get("/connections/status")
    policy = response.headers["content-security-policy"]
    assert f"script-src {SCRIPT_SOURCE};" in policy
    assert "script-src 'self'" not in policy and "script-src 'unsafe-inline'" not in policy
    assert "frame-ancestors 'none'" in policy and "form-action 'self'" in policy


def test_confidential_client_authentication_still_uses_pkce_and_private_tokens(tmp_path):
    provider = Provider()
    credential = secrets.token_urlsafe(32)
    config = OIDCConfig(
        provider.issuer,
        "example-app",
        "https://app.example.com",
        tmp_path / "browser",
        client_secret=credential,
        required_group="example-users",
    )
    provider.required_authorization = (
        "Basic " + base64.b64encode((config.client_id + ":" + credential).encode()).decode()
    )
    auth = BrowserAuth(config, transport=provider.transport())
    app = auth.middleware(Starlette(routes=auth.routes()))
    with TestClient(app, base_url=config.public_url, follow_redirects=False) as client:
        assert sign_in(provider, client).status_code == 303
        data = auth.store.load(client.cookies[auth.cookie])
        assert data["sub"] == "subject-one"
        assert credential not in repr(config) + str(data)


def test_application_can_supply_one_fixed_provider_form_policy_without_duplicate_csp(system):
    auth, _, _ = system
    policy = "default-src 'self'; form-action 'self' https://provider.example.com; frame-ancestors 'none'"

    async def start(_request):
        return JSONResponse({}, headers={"Content-Security-Policy": policy})

    app = auth.middleware(Starlette(routes=[Route("/connections/start", start, methods=["POST"])]))
    with TestClient(app, base_url=auth.config.public_url) as client:
        response = client.post("/connections/start")
        assert response.headers.get_list("content-security-policy") == [policy]
        assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("age", [301, 3600])
def test_an_older_provider_session_signs_in_but_is_not_a_fresh_confirmation(system, age):
    _, provider, client = system
    provider.tamper = {"auth_time": int(time.time()) - age}
    assert sign_in(provider, client).status_code == 303
    identity = client.get("/connections/status").json()
    assert identity["auth_time"] == provider.tamper["auth_time"] and identity["reauthenticated_at"] is None


@pytest.mark.parametrize("authenticated", [None, True, pytest.param(int(time.time()) + 3600, id="future")])
def test_an_unverifiable_auth_time_is_never_a_fresh_confirmation(system, authenticated):
    _, provider, client = system
    provider.tamper = {"auth_time": authenticated}
    assert sign_in(provider, client).status_code == 303
    assert client.get("/connections/status").json()["reauthenticated_at"] is None


def test_a_recent_confirmation_counts_from_the_providers_authentication_time(system):
    _, provider, client = system
    provider.tamper = {"auth_time": int(time.time()) - 200}
    assert sign_in(provider, client).status_code == 303
    assert client.get("/connections/status").json()["reauthenticated_at"] == provider.tamper["auth_time"]


def stepping_app(auth):
    async def act(request):
        if auth.identity(request) is None or not auth.origin_ok(request):
            return auth.refused(request)
        return auth.require_fresh(request, action="connect an account") or JSONResponse({"done": True})

    async def status(request):
        who = auth.identity(request)
        return JSONResponse({**(who or {}), "fresh": auth.fresh(request)}, status_code=200 if who else 401)

    return auth.middleware(
        Starlette(
            routes=[
                *auth.routes(),
                Route("/connections/status", status),
                Route("/connections/act", act, methods=["POST"]),
            ]
        )
    )


@pytest.fixture
def stepping(system):
    auth, provider, _ = system
    with TestClient(stepping_app(auth), base_url=auth.config.public_url, follow_redirects=False) as client:
        yield auth, provider, client


def test_an_abandoned_or_cross_site_sign_in_start_keeps_the_verified_session(stepping):
    _, provider, client = stepping
    provider.tamper = {"auth_time": int(time.time()) - 3600}
    assert sign_in(provider, client).status_code == 303
    for start in ("/connections/login?reauth=1", "/connections/login"):
        assert client.get(start).status_code == 302
        identity = client.get("/connections/status")
        assert identity.status_code == 200 and identity.json()["sub"] == "subject-one"


def test_a_cancelled_step_up_keeps_the_session_without_freshness(stepping):
    _, provider, client = stepping
    provider.tamper = {"auth_time": int(time.time()) - 3600}
    assert sign_in(provider, client).status_code == 303
    started = client.get("/connections/login?reauth=1").headers["location"]
    state = parse_qs(urlsplit(started).query)["state"][0]
    cancelled = client.get("/connections/callback?" + urlencode({"error": "access_denied", "state": state}))
    assert cancelled.status_code == 403 and "Back to Connections" in cancelled.text
    identity = client.get("/connections/status").json()
    assert identity["sub"] == "subject-one" and identity["fresh"] is False


def test_an_unverified_step_up_keeps_the_earlier_session_without_freshness(stepping):
    _, provider, client = stepping
    provider.tamper = {"auth_time": int(time.time()) - 3600}
    assert sign_in(provider, client).status_code == 303
    assert sign_in(provider, client, "?reauth=1").status_code == 403
    identity = client.get("/connections/status").json()
    assert identity["sub"] == "subject-one" and identity["fresh"] is False


def test_a_refused_provider_identity_ends_the_earlier_session(stepping):
    _, provider, client = stepping
    assert sign_in(provider, client).status_code == 303
    provider.tamper = {"groups": []}
    assert sign_in(provider, client, "?reauth=1").status_code == 403
    assert client.get("/connections/status").status_code == 401


def test_a_forged_callback_navigation_does_not_sign_the_person_out(stepping):
    _, provider, client = stepping
    assert sign_in(provider, client).status_code == 303
    assert client.get("/connections/callback?code=forged&state=forged").status_code == 403
    assert client.get("/connections/status").json()["sub"] == "subject-one"


def test_a_step_up_started_near_session_expiry_can_still_complete(stepping):
    auth, provider, client = stepping
    provider.tamper = {"auth_time": int(time.time()) - 3600, "exp": int(time.time()) + 7200}
    assert sign_in(provider, client).status_code == 303
    start = time.time()
    auth.store.clock = lambda: start + auth.config.session_max_age - 50
    location = client.get("/connections/login?reauth=1").headers["location"]
    auth.store.clock = lambda: (
        start + auth.config.session_max_age + 50
    )  # The earlier identity has expired; the attempt has not.
    assert client.get("/connections/status").status_code == 401
    provider.tamper = {
        "auth_time": int(start + auth.config.session_max_age + 40),
        "exp": int(start + auth.config.session_max_age + 7200),
    }
    assert client.get(path(provider.authorize(location))).status_code == 303
    assert client.get("/connections/status").json()["fresh"] is True


def test_require_fresh_answers_with_a_step_up_link_never_a_redirect(stepping):
    auth, provider, client = stepping
    provider.tamper = {"auth_time": int(time.time()) - 3600}
    assert sign_in(provider, client).status_code == 303
    page = client.post("/connections/act", headers={"origin": auth.origin})
    assert page.status_code == 403 and "location" not in page.headers
    assert "Confirm it&#x27;s you" in page.text and "connect an account" in page.text
    assert 'href="/connections/login?reauth=1"' in page.text
    location = client.get("/connections/login?reauth=1").headers["location"]
    provider.tamper = {}
    assert client.get(path(provider.authorize(location))).headers["location"] == "/connections/"
    assert client.post("/connections/act", headers={"origin": auth.origin}).json() == {"done": True}


def test_step_up_links_return_only_to_safe_local_pages(system):
    auth, _, _ = system
    attempt = "/connect/" + "a" * 32
    assert auth.step_up_url() == "/connections/login?reauth=1"
    assert auth.step_up_url(attempt) == "/connections/login?reauth=1&next=" + attempt
    for unsafe in ("https://other.example.com", "//other.example.com", "/connections/logout"):
        assert auth.step_up_url(unsafe) == "/connections/login?reauth=1"


def test_refusals_explain_themselves_instead_of_redirecting(stepping):
    auth, provider, client = stepping
    signed_out = client.post("/connections/act", headers={"origin": auth.origin})
    assert signed_out.status_code == 401 and "location" not in signed_out.headers
    assert "Your sign-in has ended" in signed_out.text and 'href="/connections/login"' in signed_out.text
    assert sign_in(provider, client).status_code == 303
    foreign = client.post("/connections/act", headers={"origin": "https://other.example.com"})
    assert foreign.status_code == 403 and "Request refused" in foreign.text


def test_a_callback_that_loses_the_claim_never_restores_an_ended_session(stepping):
    auth, provider, client = stepping
    assert sign_in(provider, client).status_code == 303
    location = client.get("/connections/login?reauth=1").headers["location"]
    pending = client.cookies[auth.cookie]
    callback = path(provider.authorize(location))
    provider.tamper = {"groups": []}
    assert client.get(callback).status_code == 403  # The refused identity ends the session.
    client.cookies.set(auth.cookie, pending, domain="app.example.com", path="/")
    duplicate = client.get(callback)  # The same callback again, as a retried or concurrent request.
    assert duplicate.status_code == 403 and "set-cookie" not in duplicate.headers
    assert client.get("/connections/status").status_code == 401


def test_a_callback_that_loses_a_concurrent_claim_writes_nothing(stepping, monkeypatch):
    auth, provider, client = stepping
    assert sign_in(provider, client).status_code == 303
    location = client.get("/connections/login?reauth=1").headers["location"]
    # Another request claimed this pending state after this one read it (a retried or concurrent callback).
    monkeypatch.setattr(auth.store, "claim_pending", lambda sid, state: None)
    lost = client.get(path(provider.authorize(location)))
    assert lost.status_code == 403 and "set-cookie" not in lost.headers


def test_a_sign_in_attempt_expires_after_its_own_window(stepping):
    auth, provider, client = stepping
    provider.tamper = {"auth_time": int(time.time()) - 3600}
    assert sign_in(provider, client).status_code == 303
    start = time.time()
    location = client.get("/connections/login?reauth=1").headers["location"]
    auth.store.clock = lambda: start + 601
    provider.tamper = {"exp": int(start) + 7200}
    assert client.get(path(provider.authorize(location))).status_code == 403
    identity = client.get("/connections/status").json()
    assert identity["sub"] == "subject-one" and identity["fresh"] is False


def test_confirmation_and_refusal_pages_carry_their_own_safety_headers(stepping):
    from starlette.requests import Request

    from signin_window.oidc import PAGE_HEADERS

    auth, _, client = stepping
    bare = Request({"type": "http", "method": "GET", "path": "/connect/x", "headers": [], "query_string": b""})
    for response in (auth.require_fresh(bare), auth.refused(bare)):
        assert {name: response.headers.get(name) for name in PAGE_HEADERS} == PAGE_HEADERS
    served = client.post("/connections/act", headers={"origin": auth.origin})
    for name in PAGE_HEADERS:
        assert len(served.headers.get_list(name)) == 1


def test_browser_auth_forwards_host_identity_to_every_owned_html_outcome(system, monkeypatch, caplog):
    from unittest.mock import AsyncMock

    original, provider, _ = system
    metadata = PageIdentity('<img src=x onerror="bad()">', '1.2.3" <dev>', 'abcdef1234567890" <revision>')
    auth = BrowserAuth(original.config, transport=provider.transport(), identity=metadata)
    responses = []
    with TestClient(stepping_app(auth), base_url=auth.config.public_url, follow_redirects=False) as client:
        refused = client.post("/connections/act", headers={"origin": auth.origin})
        assert refused.status_code == 401
        responses.append(refused)
        callback = client.get("/connections/callback?code=private-callback&state=invalid")
        assert callback.status_code == 403
        responses.append(callback)
        with monkeypatch.context() as patch:
            patch.setattr(auth.client, "load_server_metadata", AsyncMock(side_effect=ValueError("private-provider")))
            unavailable = client.get("/connections/login")
            assert unavailable.status_code == 503
            responses.append(unavailable)
        provider.tamper["auth_time"] = int(time.time()) - 600
        assert sign_in(provider, client).status_code == 303
        confirm = client.post("/connections/act", headers={"origin": auth.origin})
        assert confirm.status_code == 403 and "Confirm and continue" in confirm.text
        responses.append(confirm)
        foreign = client.post("/connections/act", headers={"origin": "https://other.example.com"})
        assert foreign.status_code == 403
        responses.append(foreign)
        logout = client.post("/connections/logout", headers={"origin": auth.origin})
        assert logout.status_code == 200
        responses.append(logout)
        for response in responses:
            assert 'id="connection-identity"' in response.text
            assert 'data-source-revision="abcdef1234567890&quot; &lt;revision&gt;"' in response.text
            assert "&lt;img src=x onerror=&quot;bad()&quot;&gt; v1.2.3&quot; &lt;dev&gt;" in response.text
            assert "<img src=x" not in response.text
            assert response.headers["cache-control"] == "no-store"
            assert "subject-one" not in response.text
            assert "private-callback" not in response.text and "private-provider" not in response.text
        assert "private-provider" not in caplog.text and "private-callback" not in caplog.text


def test_suite_comes_from_the_deployment_directory_and_only_for_a_signed_in_visitor(tmp_path, monkeypatch, caplog):
    directory = (
        '{"name": "Example", "apps": ['
        '{"label": "App", "url": "https://app.example.com/connections/", "groups": ["example-users"]},'
        '{"label": "Ledger", "url": "https://ledger.example.com/", "groups": ["example-users"]},'
        '{"label": "Vault", "url": "https://vault.example.com/", "groups": ["vault-users"]}]}'
    )
    provider = Provider()
    config = OIDCConfig(
        provider.issuer, "example-app", "https://app.example.com", tmp_path / "browser", required_group="example-users"
    )
    assert BrowserAuth(config, transport=provider.transport()).suite_directory is None
    monkeypatch.setenv(
        "SIGNIN_WINDOW_SUITE", '{"name": "Example", "apps": [{"label": "Bad", "url": "http://bad.example.com"}]}'
    )
    assert BrowserAuth(config, transport=provider.transport()).suite_directory is None
    assert "Ignoring SIGNIN_WINDOW_SUITE" in caplog.text
    monkeypatch.setenv("SIGNIN_WINDOW_SUITE", directory)
    auth = BrowserAuth(config, transport=provider.transport())
    seen = []

    async def status(request):
        seen.append(auth.suite(request))
        return JSONResponse({})

    app = auth.middleware(Starlette(routes=[*auth.routes(), Route("/connections/status", status)]))
    with TestClient(app, base_url=config.public_url, follow_redirects=False) as client:
        client.get("/connections/status")
        assert sign_in(provider, client).status_code == 303
        client.get("/connections/status")
    assert seen[0] is None
    assert [(link.label, link.current) for link in seen[1].links] == [("App", True), ("Ledger", False)]
    assert seen[1].name == "Example" and seen[1].account == "Example One"


def test_suite_file_updates_live_requests_without_recreating_browser_auth(tmp_path, monkeypatch, caplog):
    import os

    suite_dir = tmp_path / "suite"
    suite_dir.mkdir()
    suite_file = suite_dir / "suite.json"
    suite_file.write_text(
        '{"name": "Example", "apps": ['
        '{"label": "App", "url": "https://app.example.com/connections/", "groups": ["example-users"]}]}',
        encoding="utf-8",
    )
    monkeypatch.delenv("SIGNIN_WINDOW_SUITE", raising=False)
    monkeypatch.setenv("SIGNIN_WINDOW_SUITE_FILE", str(suite_file))

    provider = Provider()
    config = OIDCConfig(
        provider.issuer, "example-app", "https://app.example.com", tmp_path / "browser", required_group="example-users"
    )
    auth = BrowserAuth(config, transport=provider.transport())
    seen = []

    async def status(request):
        seen.append(auth.suite(request))
        return JSONResponse({})

    app = auth.middleware(Starlette(routes=[*auth.routes(), Route("/connections/status", status)]))
    with TestClient(app, base_url=config.public_url, follow_redirects=False) as client:
        assert sign_in(provider, client).status_code == 303
        client.get("/connections/status")

        staged = suite_dir / ".suite.json.tmp"
        staged.write_text(
            '{"name": "Example", "apps": ['
            '{"label": "App", "url": "https://app.example.com/connections/", "groups": ["example-users"]},'
            '{"label": "Ledger", "url": "https://ledger.example.com/", "groups": ["example-users"]}]}',
            encoding="utf-8",
        )
        os.replace(staged, suite_file)
        client.get("/connections/status")

        corrupt = suite_dir / ".suite.json.bad"
        corrupt.write_text('{"name": "Example", "apps": [{"label": "Bad", "url": "http://bad.example.com"}]}')
        os.replace(corrupt, suite_file)
        client.get("/connections/status")

    assert [link.label for link in seen[0].links] == ["App"]
    assert [link.label for link in seen[1].links] == ["App", "Ledger"]
    assert [link.label for link in seen[2].links] == ["App", "Ledger"]
    assert "Ignoring SIGNIN_WINDOW_SUITE_FILE" in caplog.text


def test_custom_root_home_redirects_to_root_and_scopes_page_headers(tmp_path):
    provider = Provider()
    config = OIDCConfig(
        provider.issuer, "example-app", "https://app.example.com", tmp_path / "browser", required_group="example-users"
    )
    auth = BrowserAuth(config, transport=provider.transport(), home="/")
    assert auth.home == "/"
    assert auth.step_up_url() == "/connections/login?reauth=1"

    async def index(_request):
        return JSONResponse({"ok": True})

    async def mcp(_request):
        return JSONResponse({"mcp": True})

    app = auth.middleware(Starlette(routes=[Route("/", index), Route("/mcp", mcp), *auth.routes()]))
    with TestClient(app, base_url=config.public_url, follow_redirects=False) as client:
        callback = sign_in(provider, client)
        assert callback.status_code == 303
        assert callback.headers["location"] == "/"

        root = client.get("/")
        assert root.status_code == 200
        assert root.headers["x-frame-options"] == "DENY"
        assert "frame-ancestors 'none'" in root.headers["content-security-policy"]

        other = client.get("/mcp")
        assert other.status_code == 200
        assert "x-frame-options" not in other.headers
        assert "content-security-policy" not in other.headers

        refused = client.post("/connections/logout", headers={"origin": "https://other.example.com"})
        assert refused.status_code == 403
        assert 'href="/"' in refused.text


@pytest.mark.parametrize(
    "bad_home",
    [
        "",
        "relative",
        "//evil.example.com",
        "/\\evil.example.com",
        "/a\x00b",
        "/../escape",
        "/a?x=1",
        "/a#b",
        "/a b",
        "/connections/login",
        "/connections/callback/",
        "/connections/logout",
    ],
)
def test_invalid_home_path_is_refused(tmp_path, bad_home):
    provider = Provider()
    config = OIDCConfig(provider.issuer, "example-app", "https://app.example.com", tmp_path / "browser")
    with pytest.raises(ValueError, match="Browser home"):
        BrowserAuth(config, transport=provider.transport(), home=bad_home)


def test_prefixed_custom_home_applies_page_headers_on_stripped_local_path(tmp_path):
    provider = Provider()
    config = OIDCConfig(provider.issuer, "example-app", "https://app.example.com/app", tmp_path / "browser")
    auth = BrowserAuth(config, transport=provider.transport(), home="/")
    assert auth.home == "/app/"

    async def index(_request):
        return JSONResponse({"ok": True})

    app = auth.middleware(Starlette(routes=[Route("/", index), *auth.routes()]))
    with TestClient(app, base_url="https://app.example.com", follow_redirects=False) as client:
        response = client.get("/")
        assert response.status_code == 200
        assert response.headers["x-frame-options"] == "DENY"
        assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


def test_overlapping_logins_share_pending_cookie_and_first_callback_succeeds(system):
    auth, provider, client = system
    first = client.get("/connections/login")
    cookie_after_first = client.cookies[auth.cookie]
    second = client.get("/connections/login")
    assert client.cookies[auth.cookie] == cookie_after_first
    assert "Max-Age=600" in second.headers["set-cookie"]

    cb1 = path(provider.authorize(first.headers["location"]))
    cb2 = path(provider.authorize(second.headers["location"]))

    res1 = client.get(cb1)
    assert res1.status_code == 303
    assert client.cookies[auth.cookie] != cookie_after_first
    assert client.get("/connections/status").status_code == 200

    # The superseded sibling callback is rejected without disturbing the new session.
    res2 = client.get(cb2)
    assert res2.status_code == 403 and "set-cookie" not in res2.headers
    assert client.get("/connections/status").status_code == 200


def test_forged_callback_does_not_destroy_sibling_pending_login(system):
    _, provider, client = system
    login = client.get("/connections/login")
    cb = path(provider.authorize(login.headers["location"]))

    forged = client.get("/connections/callback?code=forged&state=wrong-state")
    assert forged.status_code == 403 and "set-cookie" not in forged.headers

    assert client.get(cb).status_code == 303
    assert client.get("/connections/status").status_code == 200


def test_pending_login_claim_is_atomic_across_workers(tmp_path):
    first, second = BrowserStore(tmp_path / "browser"), BrowserStore(tmp_path / "browser")
    sid = secrets.token_urlsafe(32)
    state = "state-atomic-1"
    assert first.save_pending(sid, state, {"next": "/connections/"}, expires=time.time() + 300)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda store: store.claim_pending(sid, state), [first, second]))
    assert sum(r is not None for r in results) == 1
    assert sum(r is None for r in results) == 1


def test_pending_logins_per_session_are_bounded(system):
    _, provider, client = system
    callbacks = []
    for _ in range(5):
        resp = client.get("/connections/login")
        callbacks.append(path(provider.authorize(resp.headers["location"])))
    # The oldest (1st) was evicted by the 5th, while the 2nd..5th remain claimable.
    assert client.get(callbacks[0]).status_code == 403
    assert client.get(callbacks[1]).status_code == 303
    assert client.get("/connections/status").status_code == 200


def test_logout_revokes_in_flight_pending_logins(stepping):
    auth, provider, client = stepping
    assert sign_in(provider, client).status_code == 303
    location = client.get("/connections/login?reauth=1").headers["location"]
    pending_cookie = client.cookies[auth.cookie]
    cb = path(provider.authorize(location))

    assert client.post("/connections/logout", headers={"origin": auth.origin}).status_code == 200
    client.cookies.set(auth.cookie, pending_cookie, domain="app.example.com", path="/")
    assert client.get(cb).status_code == 403
    assert client.get("/connections/status").status_code == 401


def test_callback_rejection_logs_static_reason_without_protocol_values(system, caplog):
    _, _, client = system
    with caplog.at_level("WARNING", logger="signin_window.oidc"):
        resp = client.get("/connections/callback?code=secret-code-123&state=secret-state-456")
    assert resp.status_code == 403
    assert "oidc_callback_rejected reason=already_consumed" in caplog.text
    assert "secret-code-123" not in caplog.text
    assert "secret-state-456" not in caplog.text


def test_hard_refusal_revokes_family_and_blocks_concurrent_sibling_callback(system):
    auth, provider, client = system
    first = client.get("/connections/login")
    second = client.get("/connections/login")
    pending_cookie = client.cookies[auth.cookie]
    cb1 = path(provider.authorize(first.headers["location"]))
    cb2 = path(provider.authorize(second.headers["location"]))

    # Callback 1 hits a provider-verified group refusal and revokes pending_cookie.
    provider.tamper = {"groups": []}
    assert client.get(cb1).status_code == 403
    assert auth.store.is_revoked(pending_cookie)

    # A racing sibling callback or save_if_not_revoked referencing pending_cookie is blocked.
    assert not auth.store.save_if_not_revoked(secrets.token_urlsafe(32), {"sub": "subject-one"}, old_sid=pending_cookie)
    client.cookies.set(auth.cookie, pending_cookie, domain="app.example.com", path="/")
    provider.tamper = {}
    assert client.get(cb2).status_code == 403
    assert client.get("/connections/status").status_code == 401

    # Fresh sign-in still works (has_active_sid mints a new cookie when presented with a revoked one).
    assert sign_in(provider, client).status_code == 303
    auth_cookie = client.cookies[auth.cookie]
    assert auth_cookie != pending_cookie
    assert client.get("/connections/status").status_code == 200


def test_expired_pending_login_logs_expired_reason_and_logout_clears_pending_cookie(system, caplog):
    auth, provider, client = system
    start = time.time()
    auth.store.clock = lambda: start
    login = client.get("/connections/login")
    cb = path(provider.authorize(login.headers["location"]))
    auth.store.clock = lambda: start + 601
    with caplog.at_level("WARNING", logger="signin_window.oidc"):
        assert client.get(cb).status_code == 403
    assert "oidc_callback_rejected reason=expired" in caplog.text

    # Logout on a pending-only cookie clears the cookie header as well.
    auth.store.clock = lambda: start + 700
    client.get("/connections/login")
    logged_out = client.post("/connections/logout", headers={"origin": auth.origin})
    assert logged_out.status_code == 200
    assert "Max-Age=0" in logged_out.headers.get("set-cookie", "")


def test_save_pending_rejects_nan_and_evicts_deterministically_on_frozen_clock(tmp_path):
    now = 1_700_000_000.0
    store = BrowserStore(tmp_path / "browser", clock=lambda: now)
    sid = secrets.token_urlsafe(32)
    with pytest.raises(ValueError, match="bounds"):
        store.save_pending(sid, "s-nan", {"next": "/"}, expires=float("nan"))
    for i in range(5):
        assert store.save_pending(sid, f"s-{i}", {"i": i}, expires=now + 600)
    assert store.claim_pending(sid, "s-0") is None
    assert store.claim_pending(sid, "s-1") == {"i": 1}


def test_session_outlives_id_token_exp_up_to_session_max_age(system):
    auth, provider, client = system
    assert auth.config.session_max_age == 43200
    start = time.time()
    auth.store.clock = lambda: start
    provider.tamper = {"exp": int(start) + 900}
    assert sign_in(provider, client).status_code == 303

    # Still valid well past the 15-minute id_token.exp, up to 12 hours.
    auth.store.clock = lambda: start + 3600
    assert client.get("/connections/status").status_code == 200
    auth.store.clock = lambda: start + 43201
    assert client.get("/connections/status").status_code == 401


def test_session_max_age_validation(tmp_path):
    provider = Provider()
    for bad in (0, 59, 86401, True, "3600"):
        with pytest.raises(ValueError, match="session max age"):
            OIDCConfig(
                provider.issuer,
                "example-app",
                "https://app.example.com",
                tmp_path / "browser",
                session_max_age=bad,  # type: ignore[arg-type]
            )


def test_backchannel_logout_revokes_all_subject_sessions_and_blocks_replay(tmp_path):
    provider = Provider()
    config = OIDCConfig(
        provider.issuer,
        "example-app",
        "https://app.example.com",
        tmp_path / "browser",
        required_group="example-users",
    )
    auth = BrowserAuth(config, transport=provider.transport())

    async def status(request):
        who = auth.identity(request)
        return JSONResponse(who or {}, status_code=200 if who else 401)

    app = auth.middleware(Starlette(routes=[*auth.routes(), Route("/connections/status", status)]))
    with (
        TestClient(app, base_url=config.public_url, follow_redirects=False) as client_a1,
        TestClient(app, base_url=config.public_url, follow_redirects=False) as client_a2,
        TestClient(app, base_url=config.public_url, follow_redirects=False) as client_b,
    ):
        assert sign_in(provider, client_a1).status_code == 303
        assert sign_in(provider, client_a2).status_code == 303
        # Start an in-flight step-up on client_a1 that must also be revoked.
        step_up_loc = client_a1.get("/connections/login?reauth=1").headers["location"]
        step_up_cb = path(provider.authorize(step_up_loc))
        # Sign in a different subject on client_b.
        login_b = client_b.get("/connections/login")
        assert (
            client_b.get(path(provider.authorize(login_b.headers["location"], subject="subject-two"))).status_code
            == 303
        )

        token = provider.logout_token(sub="subject-one", jti="jti-unique-1")
        resp = client_a1.post(
            "/connections/backchannel-logout",
            content=urlencode({"logout_token": token}),
            headers={"content-type": "application/x-www-form-urlencoded"},
        )
        assert resp.status_code == 200
        assert resp.headers["cache-control"] == "no-store"
        assert "set-cookie" not in resp.headers

        # Both sessions and the pending step-up for subject-one are revoked; subject-two is untouched.
        assert client_a1.get("/connections/status").status_code == 401
        assert client_a2.get("/connections/status").status_code == 401
        assert client_a1.get(step_up_cb).status_code == 403
        assert client_b.get("/connections/status").json()["sub"] == "subject-two"

        # Replaying the exact same jti is rejected.
        replay = client_a1.post(
            "/connections/backchannel-logout",
            content=urlencode({"logout_token": token}),
            headers={"content-type": "application/x-www-form-urlencoded"},
        )
        assert replay.status_code == 400


@pytest.mark.parametrize(
    ("kwargs", "expected_reason"),
    [
        ({"aud": "wrong-client"}, "invalid_claims"),
        ({"typ": "at+jwt"}, "invalid_claims"),
        ({"extra": {"nonce": "forbidden"}}, "invalid_claims"),
        ({"extra": {"events": {}}}, "invalid_claims"),
        ({"extra": {"iat": 1}}, "invalid_claims"),
        ({"extra": {"exp": 1}}, "expired_token"),
        ({"extra": {"sub": ""}}, "invalid_claims"),
    ],
)
def test_backchannel_logout_rejects_invalid_tokens_without_revoking_or_leaking(system, caplog, kwargs, expected_reason):
    _, provider, client = system
    assert sign_in(provider, client).status_code == 303
    token = provider.logout_token(jti="secret-jti-value-999", **kwargs)
    with caplog.at_level("WARNING", logger="signin_window.oidc"):
        resp = client.post(
            "/connections/backchannel-logout",
            content=urlencode({"logout_token": token}),
            headers={"content-type": "application/x-www-form-urlencoded"},
        )
    assert resp.status_code == 400
    assert f"oidc_backchannel_logout_rejected reason={expected_reason}" in caplog.text
    assert "secret-jti-value-999" not in caplog.text
    assert client.get("/connections/status").status_code == 200


def test_backchannel_logout_rejects_wrong_signature_and_migrates_legacy_db(tmp_path):
    import sqlite3

    from joserfc.jwk import RSAKey

    # Seed a legacy 0.16.1 browser.sqlite3 without issuer/sub columns on sessions.
    folder = tmp_path / "browser"
    folder.mkdir(mode=0o700)
    db_path = folder / "browser.sqlite3"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE sessions (id TEXT PRIMARY KEY, data TEXT, expires REAL)")
    legacy_sid = secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO sessions VALUES (?,?,?)",
        (
            BrowserStore.digest(legacy_sid),
            '{"issuer":"https://identity.example.com","sub":"subject-legacy","groups":["example-users"],"claims":{},"expires":9999999999}',
            9999999999.0,
        ),
    )
    conn.commit()
    conn.close()
    db_path.chmod(0o600)

    provider = Provider()
    config = OIDCConfig(
        provider.issuer,
        "example-app",
        "https://app.example.com",
        folder,
        required_group="example-users",
    )
    auth = BrowserAuth(config, transport=provider.transport())
    app = auth.middleware(
        Starlette(
            routes=[
                *auth.routes(),
                Route(
                    "/connections/status",
                    lambda r: JSONResponse(auth.identity(r) or {}, status_code=200 if auth.identity(r) else 401),
                ),
            ]
        )
    )
    with TestClient(app, base_url=config.public_url, follow_redirects=False) as client:
        client.cookies.set(auth.cookie, legacy_sid, domain="app.example.com", path="/")
        assert client.get("/connections/status").json()["sub"] == "subject-legacy"

        # Wrong signing key is rejected and leaves the legacy session intact.
        bad_key = RSAKey.generate_key()
        bad_key.ensure_kid()
        bad_token = provider.logout_token(sub="subject-legacy", key=bad_key)
        assert (
            client.post(
                "/connections/backchannel-logout",
                content=urlencode({"logout_token": bad_token}),
                headers={"content-type": "application/x-www-form-urlencoded"},
            ).status_code
            == 400
        )
        assert client.get("/connections/status").status_code == 200

        # Valid logout token revokes even the legacy session row.
        good_token = provider.logout_token(sub="subject-legacy")
        assert (
            client.post(
                "/connections/backchannel-logout",
                content=urlencode({"logout_token": good_token}),
                headers={"content-type": "application/x-www-form-urlencoded"},
            ).status_code
            == 200
        )
        assert client.get("/connections/status").status_code == 401


def test_backchannel_logout_jwks_cooldown_alg_rejection_and_body_bounds(system):
    from joserfc.jwk import RSAKey

    _, provider, client = system
    assert sign_in(provider, client).status_code == 303
    jwks_calls_before = provider.calls.count("/jwks")

    # Malformed token and disallowed alg ("none" / "HS256") are rejected before touching JWKS.
    none_header = base64.urlsafe_b64encode(b'{"alg":"none","typ":"logout+jwt"}').rstrip(b"=").decode()
    hs_header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"logout+jwt"}').rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(b'{"sub":"subject-one"}').rstrip(b"=").decode()
    for bad in ("not-a-jwt", f"{none_header}.{payload}.sig", f"{hs_header}.{payload}.sig"):
        assert (
            client.post(
                "/connections/backchannel-logout",
                content=urlencode({"logout_token": bad}),
                headers={"content-type": "application/x-www-form-urlencoded"},
            ).status_code
            == 400
        )
    assert provider.calls.count("/jwks") == jwks_calls_before

    # Wrong content-type and oversized body are rejected.
    assert (
        client.post(
            "/connections/backchannel-logout",
            content='{"logout_token":"x"}',
            headers={"content-type": "application/json"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/connections/backchannel-logout",
            content="logout_token=" + "a" * 20000,
            headers={"content-type": "application/x-www-form-urlencoded"},
        ).status_code
        == 400
    )

    # Forced JWKS refresh is rate-limited by _JWKS_REFRESH_COOLDOWN on repeated bad signatures.
    bad_key = RSAKey.generate_key()
    bad_key.ensure_kid()
    bad_token = provider.logout_token(sub="subject-one", key=bad_key)
    for _ in range(3):
        assert (
            client.post(
                "/connections/backchannel-logout",
                content=urlencode({"logout_token": bad_token}),
                headers={"content-type": "application/x-www-form-urlencoded"},
            ).status_code
            == 400
        )
    # Only initial fetch (if uncached) + 1 forced refresh within the cooldown window.
    assert provider.calls.count("/jwks") - jwks_calls_before <= 2

    # List aud and 255-char sub are accepted; premature nbf is rejected.
    long_sub = "s" * 255
    login = client.get("/connections/login")
    assert client.get(path(provider.authorize(login.headers["location"], subject=long_sub))).status_code == 303
    assert (
        client.post(
            "/connections/backchannel-logout",
            content=urlencode(
                {"logout_token": provider.logout_token(sub=long_sub, extra={"nbf": int(time.time()) + 300})}
            ),
            headers={"content-type": "application/x-www-form-urlencoded"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/connections/backchannel-logout",
            content=urlencode(
                {"logout_token": provider.logout_token(sub=long_sub, aud=["other-client", "example-app"])}
            ),
            headers={"content-type": "application/x-www-form-urlencoded"},
        ).status_code
        == 200
    )
    assert client.get("/connections/status").status_code == 401


def test_automatic_entry_respects_explicit_logout_until_manual_restart(system):
    auth, provider, client = system
    automatic = "/connections/login?automatic=1"
    assert sign_in(provider, client).status_code == 303
    assert client.get(automatic).headers["location"] == auth.home
    assert client.post("/connections/logout", headers={"origin": auth.origin}).status_code == 200
    for _ in range(2):
        stopped = client.get(automatic)
        assert stopped.status_code == 200 and 'href="/connections/login"' in stopped.text
        assert "location" not in stopped.headers
    assert sign_in(provider, client).status_code == 303
    assert client.get("/connections/status").status_code == 200
    assert client.get(automatic).headers["location"] == auth.home


def test_entry_returns_only_to_registered_page(tmp_path):
    provider = Provider()
    config = OIDCConfig(provider.issuer, "example-app", "https://app.example.com", tmp_path / "browser")
    auth = BrowserAuth(config, home="/", transport=provider.transport(), return_path=lambda p: p == "/?tab=library")

    async def library(request):
        return auth.entry(request, next="/?tab=library")

    app = auth.middleware(Starlette(routes=[*auth.routes(), Route("/library", library)]))
    with TestClient(app, base_url=config.public_url, follow_redirects=False) as client:
        entry = client.get("/library")
        assert entry.status_code == 303 and entry.headers["cache-control"] == "no-store"
        login = client.get(entry.headers["location"])
        assert "prompt=" not in login.headers["location"]
        assert client.get(path(provider.authorize(login.headers["location"]))).headers["location"] == "/?tab=library"
        assert sign_in(provider, client, "?next=/other").headers["location"] == "/"


def test_recovery_never_automatically_restarts_login(system):
    _, _, client = system
    for reason, expected in [("access_denied", 403), ("temporarily_unavailable", 503), ("login_required", 401)]:
        start = client.get("/connections/login?automatic=1")
        state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
        failed = client.get("/connections/callback", params={"error": reason, "state": state})
        assert failed.status_code == expected and "location" not in failed.headers
        assert 'href="/connections/login"' in failed.text


@pytest.mark.parametrize("target", ["//example.com", "/a/../b", "/%2f", "/connections/login", "/a#b", "/a\\b"])
def test_return_policy_cannot_expand_beyond_local_pages(tmp_path, target):
    provider = Provider()
    config = OIDCConfig(provider.issuer, "example-app", "https://app.example.com", tmp_path / "browser")
    auth = BrowserAuth(config, home="/", transport=provider.transport(), return_path=lambda _: True)
    with TestClient(
        auth.middleware(Starlette(routes=auth.routes())), base_url=config.public_url, follow_redirects=False
    ) as client:
        assert sign_in(provider, client, "?" + urlencode({"next": target})).headers["location"] == "/"


def test_browser_auth_disables_proxy_trust_env_by_default_and_supports_opt_in(system):
    auth, _, _ = system
    assert auth.trust_env is False
    assert auth.client.client_kwargs.get("trust_env") is False

    opt_in = BrowserAuth(auth.config, trust_env=True)
    assert opt_in.trust_env is True
    assert opt_in.client.client_kwargs.get("trust_env") is True


@pytest.mark.parametrize(
    "tamper_meta",
    [
        {"token_endpoint": "http://identity.example.com/token"},
        {"issuer": "https://other.example.com"},
    ],
)
def test_cold_browser_auth_rejects_untrusted_metadata_in_callback(tmp_path, tamper_meta):
    import httpx2

    provider = Provider()
    config = OIDCConfig(
        provider.issuer, "example-app", "https://app.example.com", tmp_path / "browser", required_group="example-users"
    )
    auth1 = BrowserAuth(config, transport=provider.transport())
    app1 = auth1.middleware(Starlette(routes=auth1.routes()))
    with TestClient(app1, base_url=config.public_url, follow_redirects=False) as client1:
        start = client1.get("/connections/login")
        assert start.status_code == 302
        callback_path = path(provider.authorize(start.headers["location"]))
        cookies = dict(client1.cookies)

    token_posts = []
    base_transport = provider.transport()

    async def tampered_handler(request):
        if request.url.path == "/.well-known/openid-configuration":
            response = await base_transport.handle_async_request(request)
            import json

            body = json.loads(response.content)
            body.update(tamper_meta)
            return httpx2.Response(200, json=body)
        if request.url.path == "/token":
            token_posts.append(str(request.url))
        return await base_transport.handle_async_request(request)

    cold_auth = BrowserAuth(config, transport=httpx2.MockTransport(tampered_handler))
    app2 = cold_auth.middleware(Starlette(routes=cold_auth.routes()))
    with TestClient(app2, base_url=config.public_url, follow_redirects=False, cookies=cookies) as client2:
        resp = client2.get(callback_path)
        assert resp.status_code == 403
    assert token_posts == []


@pytest.mark.asyncio
async def test_browser_store_sql_lock_does_not_stall_event_loop(tmp_path):
    import asyncio
    import sqlite3
    import threading

    import httpx2

    provider = Provider()
    config = OIDCConfig(
        provider.issuer, "example-app", "https://app.example.com", tmp_path / "browser", required_group="example-users"
    )
    auth = BrowserAuth(config, transport=provider.transport())
    sid = secrets.token_urlsafe(32)
    auth.store.save(
        sid,
        {
            "issuer": provider.issuer,
            "sub": "subject-one",
            "groups": ["example-users"],
            "name": "Example One",
            "expires": time.time() + 3600,
            "claims": {"person_id": "first"},
        },
    )

    async def status(request):
        return JSONResponse({"ok": True})

    app = auth.middleware(Starlette(routes=[*auth.routes(), Route("/connections/status", status)]))

    locked = threading.Event()

    def hold_lock():
        conn = sqlite3.connect(auth.store.path, isolation_level=None)
        try:
            conn.execute("BEGIN EXCLUSIVE")
            locked.set()
            time.sleep(0.15)
        finally:
            conn.execute("ROLLBACK")
            conn.close()

    holder = threading.Thread(target=hold_lock)
    holder.start()
    assert await asyncio.to_thread(locked.wait, 2)
    try:
        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app),
            base_url=config.public_url,
            cookies={auth.cookie: sid},
        ) as client:
            t0 = time.monotonic()
            req_task = asyncio.create_task(client.get("/connections/status"))
            timer_task = asyncio.create_task(asyncio.sleep(0.005))
            await timer_task
            timer_elapsed = time.monotonic() - t0
            assert timer_elapsed < 0.06, f"event loop stalled for {timer_elapsed:.3f}s"
            resp = await req_task
            assert resp.status_code == 200
    finally:
        holder.join(2)


def test_commit_session_rotation_is_atomic(tmp_path):
    store = BrowserStore(tmp_path / "browser")
    old_sid = secrets.token_urlsafe(32)
    original = {"issuer": "https://id.example.com", "sub": "u1", "expires": time.time() + 3600}
    assert store.save_if_not_revoked(old_sid, original)
    stored_original = store.load(old_sid)

    oversized = {**stored_original, "blob": "x" * 70000}
    with pytest.raises(ValueError, match="exceeds its bounds"):
        store.commit_session(old_sid, stored_original, oversized)
    assert store.load(old_sid) == stored_original

    updated = {**stored_original, "name": "Rotated"}
    saved, new_sid = store.commit_session(old_sid, stored_original, updated)
    assert saved is True and new_sid != old_sid
    assert store.load(old_sid) == {}
    assert store.load(new_sid)["name"] == "Rotated"
