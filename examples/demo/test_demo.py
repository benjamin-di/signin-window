"""Browser acceptance for the local demo. Run with the browser group and NOVNC_DIR."""

import asyncio
import socket
from contextlib import asynccontextmanager

import pytest
import uvicorn
from app import make_app
from playwright.async_api import async_playwright, expect


@asynccontextmanager
async def demo(*, ttl=120):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        origin = f"http://127.0.0.1:{sock.getsockname()[1]}"
        app = make_app(origin, link_ttl=ttl)
        server = uvicorn.Server(uvicorn.Config(app, log_level="warning", access_log=False))
        task = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            async with asyncio.timeout(10):
                while not server.started:
                    if task.done():
                        await task
                        raise RuntimeError("Demo did not start")
                    await asyncio.sleep(0.05)
            yield origin
        finally:
            server.should_exit = True
            await task


async def open_window(page, origin):
    await page.goto(origin)
    await page.locator("form button").click()
    await page.locator("#go").click()
    iframe = await page.wait_for_selector("#view iframe")
    frame = await iframe.content_frame()
    await frame.wait_for_function("document.documentElement.classList.contains('noVNC_connected')")
    # Let the initial connection overlay clear before interacting with the canvas.
    await frame.locator("#noVNC_transition").wait_for(state="hidden")
    return frame.locator("#noVNC_container canvas").first


@pytest.mark.asyncio
async def test_guest_and_cancel():
    async with demo() as origin, async_playwright() as pw:
        browser = await pw.chromium.launch()
        phone = await browser.new_page(viewport={"width": 390, "height": 844}, has_touch=True)
        canvas = await open_window(phone, origin)
        # Tap the guest button through noVNC, with no handle to the provider page.
        await expect(canvas).to_have_attribute("width", "500")
        await expect(canvas).to_be_visible()
        box = await canvas.bounding_box()
        await canvas.tap(position={"x": box["width"] / 2, "y": box["height"] * 0.63})
        await expect(phone.locator("#done")).to_contain_text("Seat 12A", timeout=15000)
        await expect(phone.locator("iframe")).to_have_count(0)
        assert (await phone.request.get(phone.url)).status == 404
        desktop = await browser.new_page()
        await open_window(desktop, origin)
        await desktop.get_by_role("button", name="Cancel sign-in").click()
        # Windows.close allows ten seconds for shutdown, then the relay can poll again.
        await expect(desktop.locator("#done")).to_contain_text("Sign-in cancelled", timeout=20000)
        state = await desktop.request.get(desktop.url + "/state")
        assert (await state.json())["state"] == "cancelled"
        await expect(desktop.locator("iframe")).to_have_count(0)
        await browser.close()


@pytest.mark.asyncio
async def test_origin_and_expiry():
    async with demo(ttl=1) as origin, async_playwright() as pw:
        client = await pw.request.new_context()
        assert (await client.post(origin, headers={"Origin": "https://example.com"})).status == 403
        link = await client.post(origin, headers={"Origin": origin})
        assert link.ok and link.url.startswith(origin + "/connect/")
        assert (await (await client.get(link.url + "/state")).json())["state"] == "ready"
        await asyncio.sleep(1.1)
        expired = await client.post(link.url + "/start")
        assert expired.status == 404 and await expired.json() == {"state": "expired"}
        await client.dispose()
