"""A single-user, local sign-in with a fictional site. No accounts or external provider requests."""

import asyncio
import os
from contextlib import asynccontextmanager
from pathlib import Path

from playwright.async_api import Route as BrowserRoute
from playwright.async_api import async_playwright
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import Route

from signin_window.browser import LAUNCH_ARGS, browser_environment, harden
from signin_window.client import LocalBackend
from signin_window.page import PageText
from signin_window.relay import HEADERS, LinkLimited, Relay
from signin_window.service import Window, Windows

HERE = Path(__file__).parent
SITE = "https://example.com"
ORIGIN = "http://127.0.0.1:8765"


async def provider(route: BrowserRoute) -> None:
    """Fulfil both pages in memory. No network request goes to example.com."""
    request = route.request
    if request.url == SITE + "/signin" and request.method == "GET":
        await route.fulfill(path=HERE / "provider.html", content_type="text/html")
    elif request.url == SITE + "/confirm" and request.method == "POST":
        await route.fulfill(
            content_type="text/html",
            headers={"Set-Cookie": "pass=demo; Secure; HttpOnly; SameSite=Strict; Path=/"},
            body="<title>Daybreak</title>Opening your ticket…",
        )
    else:
        await route.abort()


async def sign_in(window: Window) -> dict | None:
    async with async_playwright() as playwright:
        width, height = window.size
        context = await playwright.chromium.launch_persistent_context(
            window.temp_profile(),
            headless=False,
            no_viewport=True,
            env=browser_environment(window.env()),
            accept_downloads=False,
            service_workers="block",
            args=[
                *LAUNCH_ARGS,
                "--window-position=0,0",
                f"--window-size={width},{height}",
                "--host-resolver-rules=MAP * ~NOTFOUND",
            ],
        )
        try:
            await harden(context)
            await context.route("**/*", provider)
            page = context.pages[0] if context.pages else await context.new_page()
            await page.goto(SITE + "/signin")
            window.waiting("example.com")
            while not window.cancelled.is_set():
                if page.url == SITE + "/confirm":
                    window.saving()
                    return {"cookies": await context.cookies(SITE)}
                await asyncio.sleep(0.2)
            return None
        finally:
            await context.close()


def accept(link, session):
    # Only this fictional site uses a fixed marker. Real apps must verify the
    # provider account, permissions and current attempt before saving anything.
    if any(c["name"] == "pass" and c["value"] == "demo" and c["domain"] == "example.com" for c in session["cookies"]):
        link.show(name="Seat 12A")
        return "connected"
    return "failed"


def make_app(origin: str = ORIGIN, *, link_ttl: int = 120) -> Starlette:
    windows = Windows(sign_in, slots=1, minutes=2)
    text = PageText(
        service="Daybreak",
        reconnect=True,
        return_url="/",
        title="Connect Daybreak",
        intro_html="Open a temporary browser to retrieve your sample ticket. No password needed.",
        button="Open sign-in window",
        help_html="Select <b>Sign in as a guest</b> in the remote browser. This demo uses invented data.",
    ).with_outcomes(
        connected="<p class=ok>✓</p><h1>Ticket unlocked</h1><p>Coast Express · {name}</p>"
        "<p>The window has closed. The demo discarded the session.</p>"
    )
    relay = Relay(
        LocalBackend(windows, os.environ.get("NOVNC_DIR", "/opt/novnc")),
        origin + "/connect",
        text=text,
        on_signed_in=accept,
        link_ttl=link_ttl,
        links_per_hour=60,
    )

    @asynccontextmanager
    async def lifespan(app):
        async with windows.lifespan(), relay.lifespan():
            yield

    async def home(request: Request) -> Response:
        if request.method == "GET":
            return HTMLResponse(
                (HERE / "home.html").read_text(),
                headers={
                    **HEADERS,
                    "Referrer-Policy": "same-origin",
                    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; "
                    "frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
                },
            )
        if request.headers.get("origin") != origin:
            return Response(status_code=403)
        try:
            link = relay.create("guest")
        except LinkLimited:
            return Response("Demo limit reached. Try later.", status_code=429)
        return RedirectResponse(link.url, status_code=303, headers=HEADERS)

    return Starlette(
        routes=[Route("/", home, methods=["GET", "POST"]), *relay.routes("/connect")],
        middleware=[Middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1"])],
        lifespan=lifespan,
    )
