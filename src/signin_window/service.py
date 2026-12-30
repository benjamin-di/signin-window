"""The login service: sign-in windows that a person drives themselves, through noVNC.

One window = one virtual display (Xvfb), one remote-desktop server on loopback (x11vnc), and whatever your *runner*
opens on that display: normally a browser on the site's own sign-in page. Nothing in this package clicks, types or
fills anything; the person does every step of the sign-in, the site's own checks included.

A runner is ``async def runner(window) -> dict | None`` (or a plain function, run in a thread). It opens the sign-in
page on ``window.env()``'s display, calls ``window.waiting(host)`` once the page is up (the only state with a live
view), and ends in one of two ways:

- **hand-over**: it returns the session (a JSON-able dict). The window is ``signed_in`` and the session waits, for
  ``RESULT_TTL``, to be taken once (``POST /logins/{id}/result``); then it is dropped.
- **kept**: it keeps the session itself (in a profile or snapshot this service owns) and calls
  ``window.finish(state)`` with a final state of its own, such as ``"connected"`` or ``"wrong_account"``.

States: ``starting`` -> ``waiting`` -> (``saving`` ->) ``signed_in`` (hand-over) or the runner's own final state; or
``failed``, ``expired`` (past its time), ``cancelled`` (closed early), ``busy`` (the shared lock stayed taken) or
``closed`` (its session was taken). Ended windows stay readable for ``ENDED_TTL`` so the caller sees how they ended.

The HTTP API (``build_app``) needs a bearer for everything but ``/health``, noVNC's files and the person's own view,
which needs the window's view token. Only the caller that started a window gets that token.
"""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import inspect
import logging
import math
import os
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from anyio import CancelScope
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import BaseRoute, Mount, Route, WebSocketRoute
from starlette.staticfiles import StaticFiles
from starlette.types import ASGIApp, Receive, Scope, Send
from starlette.websockets import WebSocket, WebSocketDisconnect

from ._identity import stamp
from .connections import PageIdentity

log = logging.getLogger("signin_window")

#: Window sizes for the person's screen: the display is made this size, and so should the browser window be.
# Chromium's minimum window width is 500; a narrower display crops the form before the viewer can scale it.
LAYOUTS: dict[str, tuple[int, int]] = {"desktop": (1280, 860), "phone": (500, 900)}
#: Open windows: they hold a slot and can still end either way. ``saving``: the person has signed in and the runner
#: is keeping the session (a kept session); the live view is closed and a cancel no longer interrupts it.
ACTIVE = ("starting", "waiting", "saving")
#: The one state with a live view: the sign-in page is up and nothing else may be on screen.
VIEWABLE = "waiting"
RESULT_TTL = 5 * 60  # a handed-over session waits this long to be taken, then it is dropped
ENDED_TTL = 5 * 60  # an ended window stays readable this long
STATE = re.compile(r"[a-z][a-z0-9_]{0,39}\Z")
MAX_INFO = 200  # characters per public info field
MAX_REOPENS = 8  # maximum number of times a single window may reopen from saving
RECEIPT_TTL = 30  # a taken session can be asked for again this long, only with the receipt that took it
RECEIPT = re.compile(r"[A-Za-z0-9_-]{16,64}\Z")
REPLACE_WAIT = 10.0  # how long a newer window for a key waits for the older one to give up its slot
MIN_ABANDON_AFTER = 15  # longer than the relay ever waits between two polls of one window


class Busy(Exception):
    """Every window slot is in use."""


class _DisplayCancelled(Exception):
    """The window was cancelled while its display or VNC server was starting."""


_DISPLAY_ENV_KEYS = ("PATH", "HOME", "TMPDIR", "XDG_RUNTIME_DIR", "LANG", "LC_ALL")


def _display_env(*, include_xauthority: bool = False) -> dict[str, str]:
    """Minimal environment for X/VNC processes so server secrets never leak into /proc/<pid>/environ."""
    keys = _DISPLAY_ENV_KEYS + (("XAUTHORITY",) if include_xauthority else ())
    return {key: os.environ[key] for key in keys if key in os.environ}


@dataclass
class Window:
    """One sign-in window. Runners use ``env``, ``temp_profile``, ``waiting``, ``saving``, ``reopen``, ``at``,
    ``report``, ``finish`` and ``cancelled``; ``params`` holds what the caller asked for when it started the window
    (validated by the service's ``start_params``)."""

    id: str
    layout: str
    slot: int
    created: float
    deadline: float
    params: dict[str, Any] = field(default_factory=dict)
    key: str | None = None
    state: str = "starting"
    host: str = ""
    error: str | None = None
    info: dict[str, str] = field(default_factory=dict)
    result: dict[str, Any] | None = field(default=None, repr=False)
    result_at: float | None = None
    saving_at: float | None = None
    ended_at: float | None = None
    procs: list[Any] = field(default_factory=list, repr=False)
    profiles: list[str] = field(default_factory=list, repr=False)
    task: asyncio.Task | None = field(default=None, repr=False)
    #: Set when the window must stop (closed, replaced or past its time): a runner in a thread polls it.
    cancelled: threading.Event = field(default_factory=threading.Event, repr=False)
    view_token: str = field(default_factory=lambda: secrets.token_urlsafe(24), repr=False)
    display_base: int = 90
    vnc_base: int = 5990
    #: The X display and loopback VNC port the service picked when it started the window (free ones, so a window
    #: never waits for the last one's to be released); before that, the slot's own.
    display_number: int | None = None
    vnc_number: int | None = None
    _outcome: tuple[str, str | None] | None = field(default=None, repr=False)
    reopened: bool = False
    _clock: Callable[[], float] = field(default=time.monotonic, repr=False)
    _limit: float = field(default=15 * 60, repr=False)
    _guard: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _reopen_count: int = field(default=0, repr=False)
    _reopen_granted: float = field(default=0.0, repr=False)
    _shutting_down: threading.Event = field(default_factory=threading.Event, repr=False)
    #: When somebody last asked for this window or watched it (None: not handed out yet).
    _followed_at: float | None = field(default=None, repr=False)
    #: The receipt that took the session, the session, and when: kept for ``RECEIPT_TTL``.
    _taken: tuple[str, dict[str, Any], float] | None = field(default=None, repr=False)

    @property
    def display(self) -> str:
        return f":{self.display_base + self.slot if self.display_number is None else self.display_number}"

    @property
    def vnc_port(self) -> int:
        return self.vnc_base + self.slot if self.vnc_number is None else self.vnc_number

    @property
    def size(self) -> tuple[int, int]:
        return LAYOUTS[self.layout]

    def env(self, base: Mapping[str, str] | None = None) -> dict[str, str]:
        """An environment for a process on this window's display (``base`` defaults to this process's)."""
        return {**(os.environ if base is None else base), "DISPLAY": self.display}

    def temp_profile(self, prefix: str = "signin-") -> str:
        """A new private directory for a throwaway browser profile, removed when the window ends."""
        path = tempfile.mkdtemp(prefix=prefix)
        self.profiles.append(path)
        return path

    # -- what a runner reports ----------------------------------------------------------------------------------

    def waiting(self, host: str = "") -> None:
        """The sign-in page is up: the live view opens."""
        with self._guard:
            if (
                self.cancelled.is_set()
                or self.ended_at is not None
                or self._outcome is not None
                or self._shutting_down.is_set()
            ):
                return
            if host:
                self.host = str(host)[:100]
            if self.state == "starting":
                self.state = "waiting"

    def saving(self) -> None:
        """The person has signed in; the runner is now keeping the session. The live view closes, and closing the
        window no longer interrupts the runner (the sign-in is done)."""
        with self._guard:
            if (
                self.cancelled.is_set()
                or self.ended_at is not None
                or self._outcome is not None
                or self._shutting_down.is_set()
            ):
                return
            if self.state in ("starting", "waiting"):
                self.saving_at = time.monotonic()
                self.reopened = False
                self.state = "saving"

    def reopen(self, seconds: float) -> bool:
        """The runner needs the person again while keeping the session (the site asks for another confirmation):
        the live view opens again as an ordinary ``waiting`` window with ``reopened: True`` and a new deadline.
        Each window allows at most ``MAX_REOPENS`` reopens and at most the service's window limit (``minutes * 60``)
        in total granted seconds (each grant is ``min(seconds, limit - already granted)``, charged in full when
        granted regardless of how long the view stays open). Returns ``False`` once either bound is exhausted, the
        window is not ``saving``, or the service is shutting down."""
        if (
            isinstance(seconds, bool)
            or not isinstance(seconds, int | float)
            or not math.isfinite(seconds)
            or seconds <= 0
        ):
            raise ValueError("seconds must be a finite positive number")
        with self._guard:
            if (
                self.state != "saving"
                or self.cancelled.is_set()
                or self.ended_at is not None
                or self._outcome is not None
                or self._shutting_down.is_set()
            ):
                return False
            remaining = float(self._limit) - self._reopen_granted
            if self._reopen_count >= MAX_REOPENS or remaining <= 0:
                return False
            now = self._clock()
            grant = min(float(seconds), remaining)
            self._reopen_count += 1
            self._reopen_granted += grant
            self.deadline = now + grant
            self.saving_at = None
            self.reopened = True
            self.state = "waiting"
            return True

    def at(self, host: str) -> None:
        """The host the window shows now (the page tells the person where they are)."""
        with self._guard:
            self.host = str(host)[:100]

    def report(self, **fields: object) -> None:
        """Public fields for the caller (``GET /logins/{id}``), such as the account a kept session belongs to."""
        with self._guard:
            for name, value in fields.items():
                if STATE.match(name) and name not in ("id", "state", "host", "error", "layout", "reopened"):
                    self.info[name] = str(value)[:MAX_INFO]

    def finish(self, state: str, error: str | None = None) -> None:
        """End with a final state of the runner's own (a kept session: ``"connected"``, ``"wrong_account"``, ...)."""
        if not STATE.match(state) or state in (*ACTIVE, "signed_in"):
            raise ValueError(f"not a final state: {state!r}")
        with self._guard:
            self._outcome = (state, error)

    def public(self) -> dict[str, Any]:
        with self._guard:
            return {**self.info, "id": self.id, "state": self.state, "host": self.host, "error": self.error,
                    "layout": self.layout, "reopened": self.reopened}  # fmt: skip

    def view_ok(self, token: str) -> bool:
        return secrets.compare_digest(token or "", self.view_token)


Runner = Callable[[Window], Awaitable[dict[str, Any] | None]] | Callable[[Window], dict[str, Any] | None]


_UNSET: Any = object()


class Windows:
    """The service's windows: slots, displays, time limits, and the one-time hand-over of a session.

    ``lock``, if given, is held while a runner runs (a keeper that uses the same browser profile takes it too); a
    window that cannot get it within ``lock_wait`` seconds ends ``busy``. Window ``n`` (from 0) uses X display
    ``display_base + n`` and the loopback VNC port ``vnc_base + n``.

    ``abandon_after``, if given, cancels a ``starting`` or ``waiting`` window (error ``abandoned``) that nobody has
    asked for or watched for that many seconds: its caller restarted, or never got the reply that named it. Set it
    only if something follows every window (the relay does, inside ``Relay.lifespan()``), and longer than the
    relay's hooks take. Without it, such a window holds its slot until its time is up. A window that signed in
    before, ``saving`` or reopened, is never abandoned.
    """

    def __init__(
        self,
        runner: Runner,
        *,
        slots: int = 1,
        minutes: int = 15,
        xvfb: str = _UNSET,
        x11vnc: str = _UNSET,
        xvnc: str | None = None,
        lock: threading.Lock | None = None,
        lock_wait: float = 90,
        display_base: int = 90,
        vnc_base: int = 5990,
        clock: Callable[[], float] = time.monotonic,
        display: str | None = None,
        save_seconds: float = 30,
        on_window_release: Callable[[str], None] | None = None,
        abandon_after: float | None = None,
    ) -> None:
        if slots < 1 or slots > 9:
            raise ValueError("slots must be 1 to 9")
        if display is not None and (slots != 1 or not re.fullmatch(r":\d+", display)):
            raise ValueError("an existing local display requires one slot and a :number address")
        if xvnc is not None:
            if not isinstance(xvnc, str) or not xvnc.strip():
                raise ValueError("xvnc must be a non-empty binary name or path")
            if display is not None:
                raise ValueError("xvnc creates its own display and cannot attach to an existing display")
            if xvfb is not _UNSET or x11vnc is not _UNSET:
                raise ValueError("xvnc cannot be combined with explicit xvfb or x11vnc")
        if save_seconds <= 0:
            raise ValueError("save_seconds must be positive")
        if abandon_after is not None and (
            isinstance(abandon_after, bool)
            or not isinstance(abandon_after, int | float)
            or not math.isfinite(abandon_after)
            or abandon_after < MIN_ABANDON_AFTER
        ):
            raise ValueError(f"abandon_after must be at least {MIN_ABANDON_AFTER} seconds")
        self.abandon_after = abandon_after
        self.display, self.save_seconds = display, save_seconds
        self.runner, self.slots, self.limit = runner, slots, minutes * 60
        self.xvfb: str | None = None if xvnc is not None else ("Xvfb" if xvfb is _UNSET else xvfb)
        self.x11vnc: str | None = None if xvnc is not None else ("x11vnc" if x11vnc is _UNSET else x11vnc)
        self.xvnc: str | None = xvnc
        self.lock, self.lock_wait = lock, lock_wait
        self.display_base, self.vnc_base = display_base, vnc_base
        self._clock = clock
        self._on_window_release = on_window_release
        self._pending_releases: list[str] = []
        self._windows: dict[str, Window] = {}
        self._cleanup_tasks: set[asyncio.Future[Any]] = set()
        self._guard = threading.Lock()
        self._shutting_down = threading.Event()
        self._turns: dict[str, object] = {}  # key -> its newest start that has no window yet

    def _queue_release(self, window_id: str) -> None:
        """Queue ``window_id`` for ``on_window_release`` (hold ``_guard``); no-op when no hook is set."""
        if self._on_window_release is not None:
            self._pending_releases.append(window_id)

    def _flush_releases(self) -> None:
        """Invoke ``on_window_release`` outside ``self._guard`` for every queued window id."""
        if self._on_window_release is None:
            return
        while True:
            with self._guard:
                if not self._pending_releases:
                    return
                batch = list(self._pending_releases)
                self._pending_releases.clear()
            for window_id in batch:
                try:
                    self._on_window_release(window_id)
                except Exception:
                    log.warning("on_window_release callback failed for window %s", window_id[:6], exc_info=True)

    async def start(self, layout: str = "desktop", params: Mapping[str, Any] | None = None) -> Window:
        """Open a window; ``params["key"]``, if given, names what it signs in (an account, a site): a newer window
        for the same key cancels the older one, and waits up to ``REPLACE_WAIT`` for its slot if no other is free.
        Of several starts waiting for one key only the newest goes on; the others are ``Busy``."""
        if layout not in LAYOUTS:
            raise ValueError("layout")
        params = dict(params or {})
        key = str(params["key"]) if params.get("key") is not None else None
        give_up, turn = time.monotonic() + REPLACE_WAIT, object()
        if key is not None:
            with self._guard:
                self._turns[key] = turn
        try:
            while True:
                window, replacing = self._allocate(layout, params, key, turn)
                self._flush_releases()
                if window is not None:
                    break
                if not replacing or time.monotonic() >= give_up:
                    raise Busy()
                await asyncio.sleep(0.05)
                if self._shutting_down.is_set():
                    raise Busy()  # close_all may be done already: nothing would close a window opened now
        finally:
            if key is not None:
                with self._guard:
                    if self._turns.get(key) is turn:
                        del self._turns[key]

        async def _startup_display() -> None:
            try:
                await asyncio.to_thread(self.start_display, window)
            except _DisplayCancelled:
                await self._end_async(window, "cancelled")
                return
            except BaseException:
                await self._end_async(window, "failed", "display")
                raise
            if window.cancelled.is_set():
                await self._end_async(window, "cancelled")
                return
            task = asyncio.create_task(self._run(window))
            window.task = task

            def _ensure_ended(finished: asyncio.Task[Any]) -> None:
                with self._guard:
                    ended = window.ended_at is not None
                    expired = self._clock() > window.deadline
                if not ended:
                    self._end(window, "expired" if expired else "cancelled")

            task.add_done_callback(_ensure_ended)
            if window.cancelled.is_set() and not task.done():
                task.cancel()

        startup_task = asyncio.create_task(_startup_display())
        self._cleanup_tasks.add(startup_task)
        startup_task.add_done_callback(self._cleanup_tasks.discard)
        try:
            await asyncio.shield(startup_task)
        except BaseException:
            with self._guard:
                self._cancel(window)

            async def _drain_startup() -> None:
                with contextlib.suppress(BaseException):
                    await asyncio.shield(startup_task)
                if window.task is not None:
                    with self._guard:
                        self._cancel(window)
                    with contextlib.suppress(BaseException):
                        await asyncio.shield(window.task)
                if window.ended_at is None:
                    await self._end_async(window, "failed", "display")

            cleanup_task = asyncio.create_task(_drain_startup())
            self._cleanup_tasks.add(cleanup_task)
            cleanup_task.add_done_callback(self._cleanup_tasks.discard)
            with contextlib.suppress(asyncio.CancelledError):
                with CancelScope(shield=True):
                    await asyncio.shield(cleanup_task)
            raise
        with self._guard:
            window._followed_at = self._clock()  # only now can anybody ask for it
        return window

    def _allocate(
        self, layout: str, params: dict[str, Any], key: str | None, turn: object
    ) -> tuple[Window | None, bool]:
        """A new window in a free slot, or None and whether an older window of ``key`` is giving one up."""
        with self._guard:
            if self._shutting_down.is_set():
                return None, False
            self._reap()
            if key is not None and self._turns.get(key) is not turn:
                return None, False  # a newer start for this key came meanwhile: leave its window alone
            older = [w for w in self._windows.values() if key is not None and w.key == key]
            older = [w for w in older if w.state in ("starting", "waiting")]
            for other in older:
                self._cancel(other)
            used = {w.slot for w in self._windows.values() if w.state in ACTIVE}
            free = [slot for slot in range(self.slots) if slot not in used]
            if not free:
                return None, bool(older)
            now = self._clock()
            window = Window(secrets.token_urlsafe(18), layout, free[0], now, now + self.limit, params, key,
                            display_base=self.display_base, vnc_base=self.vnc_base, _clock=self._clock,
                            _limit=self.limit, _guard=self._guard,
                            _shutting_down=self._shutting_down)  # fmt: skip
            self._windows[window.id] = window
            return window, False

    def get(self, window_id: str) -> Window | None:
        """The window, if it is still known. Asking for it counts as following it (``abandon_after``)."""
        with self._guard:
            window = self._windows.get(window_id)
            if window is not None:
                self._follow(window)
            self._reap()
            window = self._windows.get(window_id)
        self._flush_releases()
        return window

    def _follow(self, window: Window) -> None:
        if window._followed_at is not None:
            window._followed_at = self._clock()

    def watching(self, window: Window) -> bool:
        """Whether the live view may go on; a live view that is open counts as following the window."""
        with self._guard:
            self._follow(window)
            return window.state == VIEWABLE

    def take(self, window_id: str) -> dict[str, Any] | None:
        """The handed-over session, once; the window is ``closed`` after that."""
        with self._guard:
            self._reap()
            window = self._windows.get(window_id)
            if window is None or window.state != "signed_in" or window.result is None:
                result = None
            else:
                result, window.result = window.result, None
                window.state, window.ended_at, window.reopened = "closed", self._clock(), False
        self._flush_releases()
        return result

    def take_with_receipt(self, window_id: str, receipt: str) -> dict[str, Any] | None:
        """``take`` for a caller that may lose the reply: the same ``receipt`` (its own, unguessable, 16 to 64
        URL-safe characters) gets the same session again for ``RECEIPT_TTL`` seconds. Nobody else does.

        Call it on the event loop, like ``build_app`` does, so that two requests cannot interleave."""
        if not isinstance(receipt, str) or not RECEIPT.match(receipt):
            raise ValueError("receipt")
        hit = False
        cached: dict[str, Any] | None = None
        with self._guard:
            self._reap()
            window = self._windows.get(window_id)
            if window is not None and window._taken is not None:
                hit = True
                cached = window._taken[1] if hmac.compare_digest(window._taken[0], receipt) else None
        if hit:
            self._flush_releases()
            return cached
        result = self.take(window_id)
        if result is not None:
            with self._guard:
                current = self._windows.get(window_id)
                if current is window and current is not None and current.state == "closed" and current._taken is None:
                    current._taken = (receipt, result, self._clock())
        self._flush_releases()
        return result

    async def close(self, window_id: str, *, cancel_only: bool = False) -> None:
        """Cancel a window that is still open, or drop a session nobody took (unless ``cancel_only``)."""
        task: asyncio.Task[Any] | None = None
        with self._guard:
            window = self._windows.get(window_id)
            if window is None:
                return
            if not cancel_only:
                window._taken = None
            if window.state == "signed_in":
                if cancel_only:
                    return
                window.result = None
                window.state, window.ended_at, window.reopened = "closed", self._clock(), False
                self._queue_release(window.id)
            elif window.state == "closed":
                if not cancel_only:
                    self._queue_release(window.id)
            elif window.state in ("starting", "waiting"):
                self._cancel(window)
                task = window.task
        self._flush_releases()
        if task is not None and task is not asyncio.current_task():
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await asyncio.wait_for(asyncio.shield(task), timeout=10)

    async def close_all(self) -> None:
        with self._guard:
            self._shutting_down.set()
            window_ids = list(self._windows)

        stop_enforcer = asyncio.Event()
        fallback_at = time.monotonic()

        async def _enforce_save_deadlines() -> None:
            while not stop_enforcer.is_set():
                now = time.monotonic()
                next_wake: float | None = None
                with self._guard:
                    for w in self._windows.values():
                        if w.state == "saving" and w.ended_at is None and not w.cancelled.is_set():
                            deadline = (w.saving_at if w.saving_at is not None else fallback_at) + self.save_seconds
                            if now >= deadline:
                                self._cancel(w)
                            elif next_wake is None or deadline < next_wake:
                                next_wake = deadline
                delay = 0.05 if next_wake is None else max(0.01, min(0.05, next_wake - now))
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(stop_enforcer.wait(), timeout=delay)

        enforcer = asyncio.create_task(_enforce_save_deadlines())
        try:
            if window_ids:
                await asyncio.gather(*(self.close(window_id) for window_id in window_ids))
            with self._guard:
                saving_tasks = [w.task for w in self._windows.values() if w.state == "saving" and w.task is not None]
            if saving_tasks:
                await asyncio.gather(*saving_tasks, return_exceptions=True)
        finally:
            stop_enforcer.set()
            with contextlib.suppress(asyncio.CancelledError):
                await enforcer
        while self._cleanup_tasks:
            await asyncio.gather(*(asyncio.shield(t) for t in list(self._cleanup_tasks)), return_exceptions=True)
        while True:
            with self._guard:
                remaining = [w for w in self._windows.values() if w.ended_at is None]
                tasks = []
                for w in remaining:
                    self._cancel(w)
                    if w.task is not None and not w.task.done():
                        tasks.append(w.task)
            if not remaining:
                break
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            with self._guard:
                still_unended = [
                    w for w in self._windows.values() if w.ended_at is None and (w.task is None or w.task.done())
                ]
            for w in still_unended:
                await self._end_async(w, "cancelled")
        while self._cleanup_tasks:
            await asyncio.gather(*(asyncio.shield(t) for t in list(self._cleanup_tasks)), return_exceptions=True)

    @contextlib.asynccontextmanager
    async def lifespan(self):
        """Enforce deadlines without API traffic; drain owned work when the host stops.

        Mount this once in an embedded application's lifespan. Synchronous runners must
        cooperate with cancellation, or run as an owned child process.
        """

        async def supervise():
            while True:
                with self._guard:
                    self._reap()
                    has_active = any(w.state in ACTIVE for w in self._windows.values())
                self._flush_releases()
                await asyncio.sleep(0.1 if has_active else 0.5)

        watchdog = asyncio.create_task(supervise())
        try:
            yield self
        finally:
            watchdog.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await watchdog
            await self.close_all()

    async def close_key(self, key: str) -> None:
        """Close every window of ``key`` (an account being removed, say)."""
        for window in [w for w in list(self._windows.values()) if w.key == key]:
            await self.close(window.id)

    def _cancel(self, window: Window) -> None:
        if window.cancelled.is_set():
            return  # repeated deadline checks must not interrupt a runner's cleanup
        window.cancelled.set()
        if window.task is not None and not window.task.done():
            window.task.cancel()

    def _reap(self) -> None:
        """Windows past their time are stopped; untaken sessions and ended windows are dropped (hold ``_guard``)."""
        now = self._clock()
        for window in list(self._windows.values()):
            if window._taken is not None and now - window._taken[2] > RECEIPT_TTL:
                window._taken = None
            if (
                window.state == "saving"
                and window.saving_at is not None
                and time.monotonic() - window.saving_at > self.save_seconds
            ):
                self._cancel(window)
                continue
            if window.state in ("starting", "waiting") and now > window.deadline:
                self._cancel(window)
            elif (
                self.abandon_after is not None
                and window.state in ("starting", "waiting")
                and not window.reopened  # signed in before: its runner ends it, by the reopening's own deadline
                and window._followed_at is not None
                and now - window._followed_at > self.abandon_after
            ):
                if not window.cancelled.is_set():
                    window.error = "abandoned"
                self._cancel(window)
            elif window.state == "signed_in" and window.result_at is not None and now - window.result_at > RESULT_TTL:
                window.result = None
                window.state, window.ended_at, window.reopened = "expired", now, False
                self._queue_release(window.id)
            elif window.state != "signed_in" and window.ended_at is not None and now - window.ended_at > ENDED_TTL:
                self._windows.pop(window.id, None)
                self._queue_release(window.id)

    # -- the runner ---------------------------------------------------------------------------------------------

    async def _run(self, window: Window) -> None:
        state_lock = threading.Lock()
        lock_state = {"held": False, "abandoned": False}
        try:
            if self.lock is not None:
                lock = self.lock
                wait = self.lock_wait

                def _acquire_guarded() -> bool:
                    got = lock.acquire(True, wait)
                    if not got:
                        return False
                    with state_lock:
                        if lock_state["abandoned"]:
                            lock.release()
                            return False
                        lock_state["held"] = True
                        return True

                got_lock = await asyncio.to_thread(_acquire_guarded)
                if not got_lock:
                    if window.cancelled.is_set():
                        raise asyncio.CancelledError
                    await self._end_async(window, "busy")
                    return
            if window.cancelled.is_set():
                raise asyncio.CancelledError
            if _is_async(self.runner):
                result = await self.runner(window)
            else:
                result = await self._in_thread(window)
            with self._guard:
                outcome = window._outcome
                cancelled = window.cancelled.is_set()
            if outcome is not None:
                await self._end_async(window, *outcome)
            elif isinstance(result, dict) and not cancelled:
                await self._end_async(window, "signed_in", result=result)
            else:
                await self._end_async(window, "failed", window.error or "no_session")
        except asyncio.CancelledError:
            with self._guard:
                outcome = window._outcome
                expired = self._clock() > window.deadline
            if outcome is not None:  # it finished all the same (a kept session being saved)
                await self._end_async(window, *outcome)
            else:
                await self._end_async(window, "expired" if expired else "cancelled")
        except Exception as exc:
            log.warning("window %s failed: %s", window.id[:6], type(exc).__name__)
            await self._end_async(window, "failed", window.error or type(exc).__name__)
        finally:
            release = False
            with state_lock:
                lock_state["abandoned"] = True
                if lock_state["held"]:
                    lock_state["held"] = False
                    release = True
            if release and self.lock is not None:
                self.lock.release()

    async def _in_thread(self, window: Window) -> dict[str, Any] | None:
        """A plain-function runner, in a thread. A thread cannot be cancelled: on cancel, ``window.cancelled`` tells
        the runner to stop, and the window waits for it, so the lock is never released under a running browser."""
        worker = asyncio.ensure_future(asyncio.to_thread(self.runner, window))
        try:
            return await asyncio.shield(worker)
        except asyncio.CancelledError:
            with self._guard:
                window.cancelled.set()
            await asyncio.wait({worker})
            with contextlib.suppress(Exception):
                worker.result()  # retrieve a cooperative runner's cancellation failure
            raise

    def _claim_end(
        self, window: Window, state: str, error: str | None = None, result: dict[str, Any] | None = None
    ) -> list[str] | None:
        with self._guard:
            if window.ended_at is not None:
                return None
            now = self._clock()
            window.reopened = False
            window.state, window.error, window.ended_at = state, error or window.error, now
            if result is not None:
                window.result, window.result_at = result, now
            profiles = list(window.profiles)
            window.profiles.clear()
            if state != "signed_in":
                self._queue_release(window.id)
            return profiles

    def _cleanup_resources(self, window: Window, profiles: list[str]) -> None:
        self.stop_display(window)
        for path in profiles:
            shutil.rmtree(path, ignore_errors=True)

    def _end(self, window: Window, state: str, error: str | None = None, result: dict[str, Any] | None = None) -> None:
        profiles = self._claim_end(window, state, error, result)
        if profiles is None:
            return
        self._flush_releases()
        self._cleanup_resources(window, profiles)
        log.info("window %s ended: %s%s", window.id[:6], state, f" ({window.error})" if window.error else "")

    async def _end_async(
        self, window: Window, state: str, error: str | None = None, result: dict[str, Any] | None = None
    ) -> None:
        profiles = self._claim_end(window, state, error, result)
        if profiles is None:
            return
        self._flush_releases()
        cleanup = asyncio.ensure_future(asyncio.to_thread(self._cleanup_resources, window, profiles))
        self._cleanup_tasks.add(cleanup)
        cleanup.add_done_callback(self._cleanup_tasks.discard)
        await asyncio.shield(cleanup)
        log.info("window %s ended: %s%s", window.id[:6], state, f" ({window.error})" if window.error else "")

    # -- the display and its remote-desktop server --------------------------------------------------------------

    #: Where X servers keep their lock files and sockets.
    x_tmp = Path("/tmp")  # noqa: S108 (fixed by X itself)
    #: How long a display or its VNC server may take to come up.
    ready_wait = 10.0

    def start_display(self, window: Window) -> None:
        """Start the window's display and its VNC server on a display number and port that are free now (another
        window's, or one a just-ended window has not released yet, are skipped), and wait until both are ready."""
        if window.cancelled.is_set():
            raise _DisplayCancelled()
        with self._guard:
            others = [w for w in self._windows.values() if w is not window and w.ended_at is None]
            window.display_number = (
                int(self.display[1:])
                if self.display is not None
                else self._free_display({w.display_number for w in others})
            )
            window.vnc_number = self._free_port({w.vnc_number for w in others})
        width, height = window.size
        if self.xvnc is not None:
            self._start_xvnc(window, width, height)
            return
        if self.display is None:
            self._start_xvfb(window, width, height)
        self._start_vnc(window)

    def _start_xvnc(self, window: Window, width: int, height: int) -> None:
        assert self.xvnc is not None
        window.procs.append(
            subprocess.Popen(
                _xvnc_args(self.xvnc, window.display, width, height, window.vnc_port),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=_display_env(),
            )
        )
        self._wait(
            lambda: (self.x_tmp / ".X11-unix" / f"X{window.display_number}").exists() and _listening(window.vnc_port),
            window,
            "Xvnc",
        )

    def _start_xvfb(self, window: Window, width: int, height: int) -> None:
        assert self.xvfb is not None
        window.procs.append(
            subprocess.Popen(
                [self.xvfb, window.display, "-screen", "0", f"{width}x{height}x24", "-nolisten", "tcp"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=_display_env(),
            )
        )
        self._wait(lambda: (self.x_tmp / ".X11-unix" / f"X{window.display_number}").exists(), window, "Xvfb")

    def _start_vnc(self, window: Window) -> None:
        assert self.x11vnc is not None
        # Loopback only: the service's WebSocket bridge, behind the view token, is the one way in.
        window.procs.append(
            subprocess.Popen(
                [self.x11vnc, "-display", window.display, "-localhost", "-rfbport", str(window.vnc_port), "-nopw",
                 "-forever", "-shared", "-quiet", "-noxdamage"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=_display_env(include_xauthority=self.display is not None),
            )
        )  # fmt: skip
        self._wait(lambda: _listening(window.vnc_port), window, "x11vnc")

    def _wait(self, ready: Callable[[], bool], window: Window, what: str) -> None:
        deadline = time.monotonic() + self.ready_wait
        while not ready():
            if window.cancelled.is_set():
                raise _DisplayCancelled()
            if any(proc.poll() is not None for proc in window.procs) or time.monotonic() > deadline:
                raise RuntimeError(f"{what} did not start")
            time.sleep(0.05)

    def _free_display(self, taken: set[int | None]) -> int:
        for number in range(self.display_base, self.display_base + 100):
            in_use = (self.x_tmp / f".X{number}-lock").exists() or (self.x_tmp / ".X11-unix" / f"X{number}").exists()
            if number not in taken and not in_use:
                return number
        raise Busy()

    def _free_port(self, taken: set[int | None]) -> int:
        for port in range(self.vnc_base, self.vnc_base + 100):
            if port not in taken and _bindable(port):
                return port
        raise Busy()

    def stop_display(self, window: Window) -> None:
        for proc in reversed(window.procs):
            with contextlib.suppress(ProcessLookupError, PermissionError):
                proc.terminate()
        for proc in window.procs:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    proc.kill()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=2)
        window.procs.clear()


def _is_async(runner: Any) -> bool:
    """Whether calling ``runner`` gives a coroutine: an ``async def``, or an object whose ``__call__`` is one."""
    return inspect.iscoroutinefunction(runner) or inspect.iscoroutinefunction(type(runner).__call__)


def _xvnc_args(xvnc: str, display: str, width: int, height: int, vnc_port: int) -> list[str]:
    """Loopback IPv4-only Xvnc argv with no TCP X11, no RFB clipboard or client resize, and a neutral desktop name."""
    return [
        xvnc,
        display,
        "-geometry",
        f"{width}x{height}",
        "-depth",
        "24",
        "-rfbport",
        str(vnc_port),
        "-localhost",
        "-UseIPv6=0",
        "-nolisten",
        "tcp",
        "-SecurityTypes",
        "None",
        "-AlwaysShared",
        "-AcceptSetDesktopSize=0",
        "-AcceptCutText=0",
        "-SendCutText=0",
        "-SendPrimary=0",
        "-SetPrimary=0",
        "-AllowOverride=",
        "-desktop",
        "Sign in",
    ]


def _bindable(port: int) -> bool:
    """Whether a server could listen on this loopback port now (x11vnc does not reuse a port still in use)."""
    with socket.socket() as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def _listening(port: int) -> bool:
    with socket.socket() as sock:
        sock.settimeout(0.2)
        return sock.connect_ex(("127.0.0.1", port)) == 0


# -- the HTTP API ---------------------------------------------------------------------------------------------------

VIEW_PAGE = """<!doctype html><meta name=viewport content="width=device-width,initial-scale=1">
<meta name=referrer content=no-referrer>
<title>{{TITLE}}</title>
<style>
 html,body{margin:0;height:100%;font:15px system-ui;background:#f4f5f4}
 header{padding:.6em 1em;background:#fff;border-bottom:1px solid #ddd}
 header b{font-size:1.05em} .url{color:#2a7a2a;font-size:.85em;margin-top:.2em}
 #screen{position:absolute;top:4.2em;bottom:2.4em;left:0;right:0;background:#fff}
 footer{position:absolute;bottom:0;left:0;right:0;padding:.5em 1em;font-size:.8em;color:#555;background:#fff;
  border-top:1px solid #ddd}
 #done{display:none;padding:3em 1em;text-align:center;font-size:1.2em}
</style>
<header><b>{{TITLE}}</b><div class=url id=url></div></header>
<div id=screen></div><div id=done></div>
<footer id=status>Sign in as you usually do. This page finishes by itself.</footer>
<script type=module>
import RFB from '/novnc/core/rfb.js';
const id = location.pathname.split('/')[2], t = new URLSearchParams(location.search).get('t');
history.replaceState(null, '', location.pathname);  // keep the token out of the address bar
const ws = (location.protocol === 'https:' ? 'wss' : 'ws') + '://' + location.host;
let rfb = null, failures = 0;
const status = document.getElementById('status');
const defaultStatus = status.textContent;
async function poll() {
  let s = null;
  try {
    const resp = await fetch(`/view/${id}/state?t=${encodeURIComponent(t)}`, {cache: 'no-store'});
    if (!resp.ok) throw new Error(String(resp.status));
    s = await resp.json();
    failures = 0;
  } catch (e) {
    failures += 1;
    status.textContent = failures >= 5
      ? 'Unable to check sign-in status. Reload or return to your application.'
      : 'Reconnecting to check sign-in status…';
    setTimeout(poll, Math.min(1000 * 2 ** Math.min(failures - 1, 3), 8000));
    return;
  }
  if (s.host) document.getElementById('url').textContent = s.host;
  if (s.state === 'waiting') {
    if (!rfb) {
      rfb = new RFB(document.getElementById('screen'), `${ws}/logins/${id}/vnc?t=${encodeURIComponent(t)}`);
      rfb.scaleViewport = true; rfb.resizeSession = false; rfb.focusOnClick = true;
    }
    status.textContent = s.reopened
      ? 'The site asks for one more confirmation.'
      : defaultStatus;
  }
  if (s.state === 'saving') {
    if (rfb) { rfb.disconnect(); rfb = null; }
    status.textContent = 'Sign-in complete. Saving your connection…';
    setTimeout(poll, 1000);
    return;
  }
  if (s.state && !['starting', 'waiting', 'saving'].includes(s.state)) {
    if (rfb) rfb.disconnect();
    document.getElementById('screen').remove();
    const d = document.getElementById('done'); d.style.display = 'block';
    d.textContent = ['signed_in', 'closed', 'connected'].includes(s.state)
      ? 'Signed in. You can close this page.' : `That did not work (${s.state}).`;
    status.textContent = ''; return;
  }
  setTimeout(poll, 1000);
}
poll();
</script>"""


class BearerOnly:
    """Every route but /health, /novnc and the person's direct view (its own token) needs the bearer, checked before
    any WebSocket handshake too. Without the direct view, the live view needs the bearer as well as its token."""

    def __init__(self, app: ASGIApp, token: str, direct_view: bool = True) -> None:
        self.app, self.expected, self.direct_view = app, f"Bearer {token}".encode(), direct_view

    def _open(self, scope: Scope) -> bool:
        path = scope.get("path") or ""
        if scope["type"] == "websocket":  # the view token is checked there
            return self.direct_view and path.startswith("/logins/") and path.endswith("/vnc")
        return path == "/health" or path.startswith("/novnc/") or (self.direct_view and path.startswith("/view/"))

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] in ("http", "websocket") and not self._open(scope):
            given = dict(scope.get("headers") or []).get(b"authorization", b"")
            if not hmac.compare_digest(given, self.expected):
                if scope["type"] == "websocket":
                    await send({"type": "websocket.close", "code": 4401})
                else:
                    await Response(status_code=401)(scope, receive, send)
                return
        await self.app(scope, receive, send)


def build_app(
    windows: Windows,
    *,
    token: str,
    novnc_dir: Path | str,
    start_params: Callable[[dict[str, Any]], Mapping[str, Any]] | None = None,
    title: str = "Sign in",
    routes: Iterable[BaseRoute] = (),
    direct_view: bool = True,
    identity: PageIdentity | None = None,
) -> Starlette:
    """The login service's API::

        POST   /logins               {"layout": "phone"|"desktop", ...} -> 201 {id, state, view_token, ...} | 503
        GET    /logins/{id}          -> {id, state, host, error, layout, ...the runner's report}
        POST   /logins/{id}/result   -> the handed-over session, once | 409 not (or no longer) signed in
                                        ({"receipt": ...} gets it again for RECEIPT_TTL if the reply was lost)
        DELETE /logins/{id}          -> 204: cancel the window, or drop an untaken session
        WS     /logins/{id}/vnc?t=   -> the window's remote-desktop stream (RFB) for noVNC, while ``waiting``
        GET    /view/{id}?t=         -> a plain page showing the window (for a person on the service's own network)
        GET    /novnc/...            -> noVNC's own files (``novnc_dir``)
        GET    /health

    ``start_params(body)`` turns the start request into the window's ``params`` (raise ``ValueError`` to refuse it
    with 400); without it, a start takes no parameters. ``routes`` adds your own (behind the bearer). With
    ``direct_view`` False there is no ``/view`` page, and the live view needs the bearer as well as the window's token
    (only your server, through the relay, can open it). ``identity`` optionally stamps the direct viewer shell
    with the host application's build metadata; noVNC files are unchanged.
    """
    if len(token) < 32:
        raise ValueError("the bearer token must have at least 32 characters")
    novnc_dir = Path(novnc_dir)

    async def health(_: Request) -> JSONResponse:
        return JSONResponse({"status": "healthy"})

    async def start(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except ValueError:
            body = {}
        body = body if isinstance(body, dict) else {}
        layout = body.get("layout") if body.get("layout") in LAYOUTS else "desktop"
        try:
            params = dict(start_params(body)) if start_params else {}
        except ValueError:
            return JSONResponse({"error": "bad_request"}, status_code=400)
        try:
            window = await windows.start(layout, params)
        except Busy:
            return JSONResponse({"error": "busy"}, status_code=503)
        return JSONResponse({**window.public(), "view_token": window.view_token}, status_code=201)

    async def state(request: Request) -> JSONResponse:
        window = windows.get(request.path_params["id"])
        if window is None:
            return JSONResponse({"error": "unknown"}, status_code=404)
        return JSONResponse(window.public())

    async def result(request: Request) -> JSONResponse:
        window_id = request.path_params["id"]
        if windows.get(window_id) is None:
            return JSONResponse({"error": "unknown"}, status_code=404)
        try:
            body = await request.json()
        except ValueError:  # no body: a caller without a receipt
            body = {}
        receipt = body.get("receipt") if isinstance(body, dict) else None
        try:
            session = windows.take(window_id) if receipt is None else windows.take_with_receipt(window_id, receipt)
        except ValueError:
            return JSONResponse({"error": "bad_request"}, status_code=400)
        if session is None:
            return JSONResponse({"error": "not_signed_in"}, status_code=409)
        return JSONResponse(session, headers={"Cache-Control": "no-store"})

    async def close(request: Request) -> Response:
        cancel_only = request.query_params.get("cancel_only") == "1"
        await windows.close(request.path_params["id"], cancel_only=cancel_only)
        return Response(status_code=204)

    async def cancel(request: Request) -> Response:
        keep = request.query_params.get("keep_reopened") == "1"
        await cancel_window(windows, request.path_params["id"], keep_reopened=keep)
        return Response(status_code=204)

    def viewable(window_id: str, view_token: str) -> Window | None:
        window = windows.get(window_id)
        return window if window is not None and window.view_ok(view_token) else None

    async def view(request: Request) -> Response:
        if viewable(request.path_params["id"], request.query_params.get("t", "")) is None:
            return Response(status_code=404)
        page = stamp(
            VIEW_PAGE.replace("{{TITLE}}", _escape(title)),
            identity,
            style=(
                "body{display:flex;flex-direction:column}header,#status{flex-shrink:0}"
                "#screen{position:static;flex:1;min-height:0}#status{position:static}#done{flex:1}"
            ),
        )
        return HTMLResponse(page, headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY"})

    async def view_state(request: Request) -> JSONResponse:
        window = viewable(request.path_params["id"], request.query_params.get("t", ""))
        if window is None:
            return JSONResponse({"state": "unknown"})
        with window._guard:
            return JSONResponse({"state": window.state, "host": window.host, "reopened": window.reopened})

    async def vnc(ws: WebSocket) -> None:
        window = viewable(ws.path_params["id"], ws.query_params.get("t", ""))
        if window is None or window.state != VIEWABLE:
            await ws.close(code=4404)
            return
        await ws.accept(subprotocol="binary" if "binary" in ws.scope.get("subprotocols", []) else None)
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", window.vnc_port)
        except OSError:
            await ws.close(code=1011)
            return
        await _pipe(ws, reader, writer, lambda: windows.watching(window))

    all_routes: list[BaseRoute] = [
        Route("/health", health),
        Route("/logins", start, methods=["POST"]),
        Route("/logins/{id}", state, methods=["GET"]),
        Route("/logins/{id}", close, methods=["DELETE"]),
        Route("/logins/{id}/cancel", cancel, methods=["POST"]),
        Route("/logins/{id}/result", result, methods=["POST"]),
        WebSocketRoute("/logins/{id}/vnc", vnc),
        *routes,
    ]
    if direct_view:
        all_routes += [
            Route("/view/{id}", view, methods=["GET"]),
            Route("/view/{id}/state", view_state, methods=["GET"]),
        ]
    if novnc_dir.is_dir():
        all_routes.append(Mount("/novnc", app=StaticFiles(directory=novnc_dir)))

    @contextlib.asynccontextmanager
    async def lifespan(_: Starlette):  # type: ignore[no-untyped-def]
        async with windows.lifespan():
            yield

    middleware = [Middleware(BearerOnly, token=token, direct_view=direct_view)]
    return Starlette(routes=all_routes, middleware=middleware, lifespan=lifespan)


async def cancel_window(windows: Windows, window_id: str, *, keep_reopened: bool = False) -> None:
    """Cancel a window that is still open; with ``keep_reopened``, not one that signed in before and was reopened."""
    with windows._guard:
        window = windows._windows.get(window_id)
        if window is None or window.state not in ("starting", "waiting") or (keep_reopened and window.reopened):
            return
        windows._cancel(window)
    await windows.close(window_id, cancel_only=True)


async def _pipe(ws: WebSocket, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                still_open: Callable[[], bool]) -> None:  # fmt: skip
    """Relay bytes both ways until either side closes or the window stops being viewable."""

    async def upstream() -> None:
        try:
            while True:
                message = await ws.receive()
                # Saving may begin while receive waits, before the periodic watcher runs.
                if message["type"] == "websocket.disconnect" or not still_open():
                    return
                writer.write(message.get("bytes") or (message.get("text") or "").encode())
                await writer.drain()
        except (WebSocketDisconnect, ConnectionError):
            return

    async def downstream() -> None:
        try:
            while data := await reader.read(65536):
                if not still_open():
                    return
                await ws.send_bytes(data)
        except (WebSocketDisconnect, ConnectionError, RuntimeError):
            return

    async def watch() -> None:  # the view ends within a quarter second of the window leaving its sign-in page
        while still_open():
            await asyncio.sleep(0.25)

    tasks = [asyncio.create_task(upstream()), asyncio.create_task(downstream()), asyncio.create_task(watch())]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        writer.close()
        # An ASGI cancellation may arrive while the two byte directions are
        # draining. Preserve its cancellation scope instead of replacing it
        # with a second cancellation from gather, and always close the socket.
        with CancelScope(shield=True):
            await asyncio.gather(*tasks, return_exceptions=True)
            with contextlib.suppress(Exception):
                await writer.wait_closed()
            with contextlib.suppress(Exception):
                await ws.close()


def _escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
