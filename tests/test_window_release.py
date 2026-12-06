"""Tests for Windows(on_window_release=...) lifecycle hook."""

from __future__ import annotations

import asyncio

import pytest

from signin_window.service import ENDED_TTL, RESULT_TTL, Window, Windows


def _make_windows(
    *,
    runner,
    clock,
    on_window_release=None,
    slots: int = 1,
) -> Windows:
    w = Windows(
        runner,
        slots=slots,
        minutes=5,
        clock=clock,
        on_window_release=on_window_release,
    )
    w.start_display = lambda _win: None  # type: ignore[method-assign]
    w.stop_display = lambda _win: None  # type: ignore[method-assign]
    return w


def test_on_window_release_non_signed_in_end() -> None:
    released: list[str] = []
    now = 100.0

    async def _fail(_win: Window) -> None:
        raise RuntimeError("boom")

    async def _run() -> None:
        wins = _make_windows(runner=_fail, clock=lambda: now, on_window_release=released.append)
        win = await wins.start()
        assert win.task is not None
        await win.task
        assert win.state == "failed"
        assert win.id in released

    asyncio.run(_run())


def test_on_window_release_take_preserves_and_close_releases() -> None:
    released: list[str] = []
    now = 100.0

    async def _ok(_win: Window) -> dict[str, str]:
        return {"ok": "1"}

    async def _run() -> None:
        wins = _make_windows(runner=_ok, clock=lambda: now, on_window_release=released.append)
        win = await wins.start()
        assert win.task is not None
        await win.task
        assert win.state == "signed_in"
        assert released == []

        # cancel_only=True on signed_in preserves
        await wins.close(win.id, cancel_only=True)
        assert released == []
        assert win.state == "signed_in"

        # take() hands over session without releasing sidecar resources
        taken = wins.take(win.id)
        assert taken == {"ok": "1"}
        assert win.state == "closed"
        assert released == []

        # cancel_only=True on closed preserves; explicit close(cancel_only=False) releases immediately
        await wins.close(win.id, cancel_only=True)
        assert released == []
        await wins.close(win.id, cancel_only=False)
        assert released == [win.id]

    asyncio.run(_run())


def test_on_window_release_close_signed_in_and_saving_preserved() -> None:
    released: list[str] = []
    now = 100.0
    saving_started = asyncio.Event()
    finish_saving = asyncio.Event()

    async def _saving(win: Window) -> dict[str, str]:
        win.saving()
        saving_started.set()
        await finish_saving.wait()
        return {"saved": "yes"}

    async def _run() -> None:
        wins = _make_windows(runner=_saving, clock=lambda: now, on_window_release=released.append)
        win = await wins.start()
        await saving_started.wait()
        # close() during saving must preserve
        await wins.close(win.id)
        assert released == []
        assert win.state == "saving"

        finish_saving.set()
        assert win.task is not None
        await win.task
        assert win.state == "signed_in"
        assert released == []

        # Explicit close(cancel_only=False) on signed_in drops and releases
        await wins.close(win.id, cancel_only=False)
        assert win.state == "closed"
        assert released == [win.id]

    asyncio.run(_run())


def test_on_window_release_result_ttl_expiry_and_eviction() -> None:
    released: list[str] = []
    now = 100.0

    async def _ok(_win: Window) -> dict[str, str]:
        return {"ok": "1"}

    async def _run() -> None:
        nonlocal now
        wins = _make_windows(runner=_ok, clock=lambda: now, on_window_release=released.append)
        win = await wins.start()
        assert win.task is not None
        await win.task
        assert released == []

        # Advance past RESULT_TTL -> expired releases
        now += RESULT_TTL + 1.0
        assert wins.get(win.id) is not None
        assert win.state == "expired"
        assert released == [win.id]

        # Advance past ENDED_TTL -> evicted releases (at-least-once)
        now += ENDED_TTL + 1.0
        assert wins.get(win.id) is None
        assert released == [win.id, win.id]

    asyncio.run(_run())


def test_on_window_release_reentrant_and_exception_isolated(caplog: pytest.LogCaptureFixture) -> None:
    seen: list[str] = []
    now = 100.0

    async def _fail(_win: Window) -> None:
        raise RuntimeError("boom")

    async def _run() -> None:
        wins_holder: list[Windows] = []

        def _hook(wid: str) -> None:
            # Re-entrant call into windows.get() must NOT deadlock (runs outside _guard)
            seen.append(wid)
            _ = wins_holder[0].get(wid)
            raise RuntimeError("hook failure must be swallowed")

        wins = _make_windows(runner=_fail, clock=lambda: now, on_window_release=_hook)
        wins_holder.append(wins)
        win = await wins.start()
        assert win.task is not None
        await win.task
        assert seen == [win.id]
        assert wins.get(win.id) is not None

    with caplog.at_level("WARNING", logger="signin_window"):
        asyncio.run(_run())
    assert "on_window_release callback failed" in caplog.text


def test_pending_releases_stays_empty_when_no_hook_configured() -> None:
    now = 100.0

    async def _fail(_win: Window) -> None:
        raise RuntimeError("boom")

    async def _run() -> None:
        nonlocal now
        wins = _make_windows(runner=_fail, clock=lambda: now, on_window_release=None)
        win = await wins.start()
        assert win.task is not None
        await win.task
        await wins.close(win.id)
        now += ENDED_TTL + 1.0
        assert wins.get(win.id) is None
        assert wins._pending_releases == []

    asyncio.run(_run())
