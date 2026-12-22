"""A window nobody follows gives its slot back, and a newer sign-in for the same key gets one."""

from __future__ import annotations

import asyncio
import contextlib
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.client import IncompleteRead
from typing import ClassVar

import pytest
from starlette.applications import Starlette
from starlette.testclient import TestClient

from signin_window.client import MAX_RECEIPTS, LocalBackend, LoginBusy, LoginClient, LoginUnavailable
from signin_window.relay import HANDOVER_WAIT, MISS_WINDOW, MISSES_PER_ADDRESS, MISSES_TOTAL, Misses, Relay
from signin_window.service import RECEIPT_TTL, Busy, Windows, build_app

TOKEN = "t" * 40
AUTH = {"Authorization": f"Bearer {TOKEN}"}


class Clock:
    now = 1000.0

    def __call__(self) -> float:
        return self.now


def no_display(windows: Windows) -> Windows:
    windows.start_display = lambda window: None
    windows.stop_display = lambda window: window.procs.clear()
    return windows


async def forever(window):
    window.waiting("example.com")
    await asyncio.Event().wait()


async def until(condition, seconds=3.0):
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "condition never held"
        await asyncio.sleep(0.01)


@pytest.mark.parametrize("value", [0, -1, 5, float("nan"), float("inf"), True, "60"])
def test_the_abandonment_limit_must_outlast_the_relays_slowest_poll(value):
    with pytest.raises(ValueError):
        Windows(forever, abandon_after=value)


def test_a_window_nobody_follows_is_cancelled_and_frees_its_slot():
    async def scenario():
        clock = Clock()
        windows = no_display(Windows(forever, clock=clock, abandon_after=60))
        async with windows.lifespan():
            window = await windows.start()
            await until(lambda: window.state == "waiting")
            clock.now += 59
            assert windows.get(window.id).state == "waiting"  # following it renews the time
            clock.now += 59
            await asyncio.sleep(0.25)
            assert window.state == "waiting"
            clock.now += 2
            await until(lambda: window.ended_at is not None)
            assert (window.state, window.error) == ("cancelled", "abandoned")
            assert (await windows.start()).state in ("starting", "waiting")

    asyncio.run(scenario())


def test_without_a_limit_an_unfollowed_window_keeps_its_whole_time():
    async def scenario():
        clock = Clock()
        windows = no_display(Windows(forever, clock=clock))
        async with windows.lifespan():
            window = await windows.start()
            clock.now += 14 * 60
            await asyncio.sleep(0.25)
            assert window.ended_at is None

    asyncio.run(scenario())


def test_saving_is_never_abandoned():
    async def scenario():
        clock, done = Clock(), asyncio.Event()

        async def runner(window):
            window.waiting("example.com")
            window.saving()
            await done.wait()
            window.finish("connected")

        windows = no_display(Windows(runner, clock=clock, abandon_after=60))
        async with windows.lifespan():
            window = await windows.start()
            await until(lambda: window.state == "saving")
            clock.now += 600
            await asyncio.sleep(0.25)
            assert window.state == "saving" and not window.cancelled.is_set()
            done.set()
            await until(lambda: window.state == "connected")

    asyncio.run(scenario())


def test_a_window_reopened_for_a_second_confirmation_is_never_abandoned():
    async def scenario():
        clock, go = Clock(), asyncio.Event()

        async def runner(window):
            window.waiting("example.com")
            window.saving()
            assert window.reopen(300)
            await go.wait()
            window.saving()
            return {"files": ["fetched before"]}

        windows = no_display(Windows(runner, slots=1, abandon_after=60, clock=clock))
        window = await windows.start()
        await until(lambda: window.reopened)
        clock.now += 200
        with windows._guard:
            windows._reap()
        assert window.state == "waiting" and not window.cancelled.is_set()
        go.set()
        await until(lambda: window.ended_at is not None)
        assert window.state == "signed_in"

    asyncio.run(scenario())


def test_a_slow_display_start_is_not_abandonment():
    async def scenario():
        clock, go = Clock(), threading.Event()
        windows = no_display(Windows(forever, clock=clock, abandon_after=60))
        windows.start_display = lambda window: go.wait(5)
        async with windows.lifespan():
            starting = asyncio.create_task(windows.start())
            await until(lambda: bool(windows._windows))
            clock.now += 100
            await asyncio.sleep(0.25)
            go.set()
            window = await starting
            await until(lambda: window.state == "waiting")
            await asyncio.sleep(0.25)
            assert window.state == "waiting"  # its time to be followed starts when it is handed out

    asyncio.run(scenario())


def test_nobody_can_abandon_a_window_before_start_has_returned_it():
    async def scenario():
        clock = Clock()

        async def runner(window):
            window.waiting("example.com")
            clock.now += 100
            windows.get("another")  # any request checks every window
            await asyncio.Event().wait()

        windows = no_display(Windows(runner, clock=clock, abandon_after=60))
        original = asyncio.shield

        async def slow_return(future):
            result = await original(future)
            await asyncio.sleep(0.02)  # the runner runs before start() returns
            return result

        asyncio.shield, window = slow_return, None
        try:
            window = await windows.start()
        finally:
            asyncio.shield = original
        assert clock.now == 1100 and windows.get(window.id) and not window.cancelled.is_set()
        await windows.close_all()

    asyncio.run(scenario())


def test_a_newer_window_for_the_same_key_waits_for_the_only_slot():
    async def scenario():
        async def runner(window):
            window.waiting("example.com")
            try:
                await asyncio.Event().wait()
            finally:
                await asyncio.sleep(0.2)  # the browser closing

        windows = no_display(Windows(runner))
        first = await windows.start(params={"key": "alice"})
        await until(lambda: first.state == "waiting")
        second = await windows.start(params={"key": "alice"})
        assert first.state == "cancelled" and second.state in ("starting", "waiting")
        with pytest.raises(Busy):
            await windows.start(params={"key": "bob"})  # another key never takes it
        assert not second.cancelled.is_set()
        await windows.close_all()

    asyncio.run(scenario())


def test_the_newest_of_several_starts_for_one_key_wins():
    async def scenario():
        windows = no_display(Windows(forever))
        started = await asyncio.gather(
            *(windows.start(params={"key": "alice"}) for _ in range(4)), return_exceptions=True
        )
        assert all(isinstance(w, Busy) or w.cancelled.is_set() for w in started[:-1])
        assert not started[-1].cancelled.is_set() and started[-1].ended_at is None
        assert not windows._turns  # nothing is kept per key
        await windows.close_all()

    asyncio.run(scenario())


def test_a_waiting_older_start_never_cancels_a_newer_window():
    async def scenario():
        async def runner(window):
            window.waiting("example.com")
            try:
                await asyncio.Event().wait()
            finally:
                await asyncio.sleep(0.02)

        windows = no_display(Windows(runner))
        first = await windows.start(params={"key": "alice"})
        await until(lambda: first.state == "waiting")
        older = asyncio.create_task(windows.start(params={"key": "alice"}))
        await until(lambda: first.ended_at is not None)  # the slot is free and the older start still sleeps
        newer = await windows.start(params={"key": "alice"})
        with pytest.raises(Busy):
            await older
        assert not newer.cancelled.is_set() and newer.ended_at is None
        await windows.close_all()

    asyncio.run(scenario())


def test_a_same_key_window_that_is_saving_or_will_not_stop_is_busy(monkeypatch):
    async def scenario():
        monkeypatch.setattr("signin_window.service.REPLACE_WAIT", 0.2)
        go = threading.Event()

        def stubborn(window):
            window.waiting("example.com")
            go.wait(5)

        windows = no_display(Windows(stubborn))
        first = await windows.start(params={"key": "alice"})
        await until(lambda: first.state == "waiting")
        with pytest.raises(Busy):
            await windows.start(params={"key": "alice"})
        go.set()
        await windows.close_all()

        async def saving(window):
            window.saving()
            await asyncio.Event().wait()

        windows = no_display(Windows(saving, save_seconds=0.1))
        first = await windows.start(params={"key": "alice"})
        await until(lambda: first.state == "saving")
        with pytest.raises(Busy):
            await windows.start(params={"key": "alice"})
        assert first.state == "saving" and not first.cancelled.is_set()
        await windows.close_all()

    asyncio.run(scenario())


def test_a_waiting_replacement_does_not_start_after_shutdown():
    async def scenario():
        async def runner(window):
            window.waiting("example.com")
            try:
                await asyncio.Event().wait()
            finally:
                await asyncio.sleep(0.1)

        windows = no_display(Windows(runner))
        first = await windows.start(params={"key": "alice"})
        await until(lambda: first.state == "waiting")
        replacing = asyncio.create_task(windows.start(params={"key": "alice"}))
        await until(first.cancelled.is_set)
        await windows.close_all()
        with pytest.raises(Busy):
            await replacing
        assert [w.id for w in windows._windows.values() if w.ended_at is None] == []

    asyncio.run(scenario())


def test_an_object_with_an_async_call_is_a_runner():
    class Runner:
        async def __call__(self, window):
            window.waiting("example.com")
            return {"cookies": []}

    async def scenario():
        windows = no_display(Windows(Runner()))
        window = await windows.start()
        await until(lambda: window.ended_at is not None)
        assert window.state == "signed_in"
        await windows.close_all()

    asyncio.run(scenario())


# -- the hand-over ----------------------------------------------------------------------------------------------------


async def signed_in(window):
    window.waiting("example.com")
    return {"cookies": ["secret"]}


def test_a_receipt_repeats_one_hand_over_to_its_holder_for_a_short_time(tmp_path):
    clock = Clock()
    windows = no_display(Windows(signed_in, clock=clock))
    with TestClient(build_app(windows, token=TOKEN, novnc_dir=tmp_path)) as client:

        def take(window_id, receipt=None):
            body = {"receipt": receipt} if receipt is not None else None
            return client.post(f"/logins/{window_id}/result", json=body, headers=AUTH)

        def signed():
            window_id = client.post("/logins", json={}, headers=AUTH).json()["id"]
            for _ in range(300):
                if client.get(f"/logins/{window_id}", headers=AUTH).json()["state"] == "signed_in":
                    return window_id
                time.sleep(0.01)
            raise AssertionError("never signed in")

        first = signed()
        assert take(first, "a" * 32).json() == {"cookies": ["secret"]}
        assert client.get(f"/logins/{first}", headers=AUTH).json()["state"] == "closed"
        assert take(first, "a" * 32).json() == {"cookies": ["secret"]}  # the reply was lost: the same receiver again
        assert take(first, "b" * 32).status_code == 409
        assert take(first).status_code == 409
        clock.now += RECEIPT_TTL + 1
        assert take(first, "a" * 32).status_code == 409
        assert "secret" not in repr(vars(windows._windows[first]))

        second = signed()
        assert take(second).status_code == 200  # without a receipt: once, as before
        assert take(second, "a" * 32).status_code == 409

        third = signed()
        assert take(third, "c" * 32).status_code == 200
        client.delete(f"/logins/{third}", headers=AUTH)
        assert take(third, "c" * 32).status_code == 409  # dropping the window drops the copy

        fourth = signed()
        for bad in ("short", "a" * 65, "a/" * 16, 7, ["x"]):
            assert take(fourth, bad).status_code == 400
        assert take(fourth, "d" * 32).status_code == 200


def test_a_service_that_overrides_take_keeps_working(tmp_path):
    class Existing(Windows):
        def take(self, window_id):  # the signature before receipts
            return super().take(window_id)

    with TestClient(build_app(no_display(Existing(signed_in)), token=TOKEN, novnc_dir=tmp_path)) as client:
        for body in (None, {"receipt": "a" * 32}):
            window_id = client.post("/logins", json={}, headers=AUTH).json()["id"]
            for _ in range(300):
                if client.get(f"/logins/{window_id}", headers=AUTH).json()["state"] == "signed_in":
                    break
                time.sleep(0.01)
            taken = client.post(f"/logins/{window_id}/result", json=body, headers=AUTH)
            assert taken.status_code == 200 and taken.json() == {"cookies": ["secret"]}


class Reply:
    """What ``urlopen`` returns: a status and a body that may break off."""

    headers: ClassVar[dict[str, str]] = {"Content-Type": "application/json"}

    def __init__(self, body, status=200):
        self.body, self.status = body, status

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return None

    def read(self, _limit):
        if isinstance(self.body, Exception):
            raise self.body
        return self.body


@pytest.mark.parametrize(
    "lost",
    [
        Reply(b""),
        Reply(b'{"error": "bad gateway"}', 502),
        Reply(IncompleteRead(b'{"coo')),
        Reply(b'{"cookies": ["o'),
        TimeoutError(),
        ConnectionResetError(),
    ],
    ids=["empty", "502", "incomplete", "truncated", "timeout", "reset"],
)
@pytest.mark.parametrize("meanwhile", ["nothing", "page closed", "expired", "replaced"])
def test_a_lost_hand_over_reply_is_asked_for_again_at_the_next_poll(lost, meanwhile):
    client, now, stored, receipts = LoginClient("http://login:8080", TOKEN), [1000.0], [], []

    class Service:
        """The session is taken by the first request, so the window reads ``closed`` from then on."""

        def open(self, request, timeout):
            if request.full_url.endswith("/logins"):
                return Reply(json.dumps({"id": "w" * 20, "view_token": "v" * 20}).encode(), 201)
            if not request.full_url.endswith("/result"):
                return Reply(json.dumps({"state": "closed" if receipts else "signed_in"}).encode())
            receipts.append(json.loads(request.data)["receipt"])
            if len(receipts) > 1:
                return Reply(b'{"cookies": ["ok"]}')
            if isinstance(lost, Exception):
                raise lost
            return lost

    client._opener = Service()
    relay = Relay(
        client,
        "https://app.example.com/connect",
        on_signed_in=lambda link, session: stored.append(session) or "connected",
        clock=lambda: now[0],
    )
    link = relay.create("alice")
    relay.start(link, "desktop")
    relay.advance(link)
    assert stored == [] and link.state == "saving"  # the person has signed in: nothing may drop it now
    if meanwhile == "page closed":
        relay.cancel(link)
    elif meanwhile == "expired":
        link.expires = now[0]  # the link runs out just after the reply was lost
        now[0] += 1
        assert relay.links("alice") == []
    elif meanwhile == "replaced":
        assert relay.replace("alice").outcome == "saving"
    now[0] += 10
    relay.tick()
    assert stored == [{"cookies": ["ok"]}] and link.state == "connected"
    assert len(receipts) == 2 and receipts[0] == receipts[1]
    now[0] += HANDOVER_WAIT + 1
    relay.tick()
    assert link.state == "connected" and link._taking is None  # recovered is final


def test_a_client_keeps_a_receipt_only_while_the_reply_is_outstanding():
    client, asked, replies = LoginClient("http://login:8080", TOKEN), [], []

    def raw(method, path, body=None, *args, **kwargs):
        asked.append(body["receipt"])
        return replies.pop(0), b"{}", "application/json"

    client._raw = raw
    replies += [502, 200, 409]
    with pytest.raises(LoginUnavailable):
        client.result("w" * 20)
    assert client.result("w" * 20) == {} and client.result("w" * 20) is None
    assert asked[0] == asked[1] != asked[2] and not client._receipts
    for i in range(300):
        replies.append(502)
        with pytest.raises(LoginUnavailable):
            client.result(f"{i:020}")
    assert len(client._receipts) == MAX_RECEIPTS


@pytest.mark.parametrize("lost", [False, True])
def test_two_calls_at_once_get_a_session_once_and_can_still_recover_it(lost):
    client, taken, losing = LoginClient("http://login:8080", TOKEN), {}, [lost]

    def raw(method, path, body=None, *args, **kwargs):
        first = taken.setdefault("receipt", body["receipt"])
        time.sleep(0.05)
        if losing[0]:
            raise LoginUnavailable("unreachable")
        return (200, b'{"cookies": ["ok"]}', "") if first == body["receipt"] else (409, b"{}", "")

    def result(_):
        try:
            return client.result("w" * 20)
        except LoginUnavailable:
            return "lost"

    client._raw = raw
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(result, range(2)))
    if lost:
        assert results == ["lost", "lost"]
        losing[0] = False
        assert client.result("w" * 20) == {"cookies": ["ok"]}
    else:
        assert sorted(results, key=bool) == [None, {"cookies": ["ok"]}]
    assert not client._receipts


@pytest.mark.parametrize("expired", [False, True])
def test_a_lost_hand_over_nobody_asks_for_again_does_not_block_its_key(expired):
    now = [1000.0]

    class Lost(Backend):
        def result(self, window_id):
            raise LoginUnavailable("unreachable")

    relay = Relay(Lost(), "https://app.example.com/connect", max_links=1, clock=lambda: now[0])  # no lifespan
    link = relay.create("alice")
    relay.start(link, "desktop")
    relay.backend.live = "signed_in"
    relay.advance(link)
    assert link.state == "saving" and relay.replace("alice").outcome == "saving"
    now[0] += relay.link_ttl + 1 if expired else HANDOVER_WAIT + 1
    assert relay.replace("alice").created
    assert link.state == "failed" and link.window_id is None and not relay._retired


def test_a_hand_over_still_asked_for_is_not_given_up():
    now, replies, stored = [1000.0], [LoginUnavailable("down")] * 12 + [{"cookies": ["ok"]}], []

    class Down(Backend):
        def result(self, window_id):
            reply = replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply

    relay = Relay(
        Down(),
        "https://app.example.com/connect",
        on_signed_in=lambda link, session: stored.append(session) or "connected",
        clock=lambda: now[0],
    )
    link = relay.create("alice")
    relay.start(link, "desktop")
    relay.backend.live = "signed_in"
    for _ in range(13):  # more than HANDOVER_WAIT in all, but never that long between two attempts
        now[0] += 9
        relay.tick()
    assert stored == [{"cookies": ["ok"]}] and link.state == "connected"


def test_starting_waits_longer_than_the_service_may_take():
    client, seen = LoginClient("http://login:8080", TOKEN), {}

    def raw(method, path, body=None, *args, **kwargs):
        seen.update(kwargs)
        return 201, json.dumps({"id": "w" * 20, "view_token": "v" * 20}).encode(), "application/json"

    client._raw = raw
    client.start()
    from signin_window.service import REPLACE_WAIT

    assert seen["timeout"] > REPLACE_WAIT + 2 * Windows.ready_wait


# -- the relay --------------------------------------------------------------------------------------------------------


class Backend:
    def __init__(self, state="waiting"):
        self.live, self.closed, self.gate = state, [], None

    def start(self, layout="desktop", **params):
        if self.gate is not None:
            self.gate.wait(5)
        return {"id": "w" * 20, "view_token": "v" * 20}

    def state(self, window_id):
        return {"state": self.live}

    def result(self, window_id):
        return None

    def close(self, window_id, *, cancel_only=False):
        self.closed.append((window_id, cancel_only))
        if self.live in ("starting", "waiting"):
            self.live = "cancelled"


def relay_run(backend, **kwargs):
    async def scenario():
        relay = Relay(backend, "https://app.example.com/connect", **kwargs)
        async with relay.lifespan():
            link = relay.create("alice")
            await asyncio.to_thread(relay.start, link, "desktop")
            await until(lambda: link.state == backend.live)
        return link

    return asyncio.run(scenario())


def test_a_relay_that_stops_closes_the_windows_it_opened():
    backend = Backend()
    link = relay_run(backend)
    assert set(backend.closed) == {("w" * 20, True)} and link.closed and link.state == "cancelled"


def test_only_the_last_lifespan_closes_windows_and_an_unopened_link_stays_usable():
    async def scenario():
        backend = Backend()
        relay = Relay(backend, "https://app.example.com/connect")
        async with relay.lifespan():
            link = relay.create("alice")
        assert not link.closed  # nothing was open: the link works in the next lifespan
        async with relay.lifespan():
            async with relay.lifespan():
                await asyncio.to_thread(relay.start, link, "desktop")
            assert backend.closed == [] and backend.live == "waiting"
        assert backend.live == "cancelled"

    asyncio.run(scenario())


def test_a_relay_that_stops_leaves_a_saving_window_alone():
    backend = Backend("saving")
    link = relay_run(backend)
    assert backend.closed == [] and backend.live == link.state == "saving"


@pytest.mark.parametrize("seen", ["waiting", "saving", "reopened"])
def test_a_stopping_relay_leaves_a_reopened_window_to_its_runner(tmp_path, seen):
    """It signed in before: the runner may still hand over what it has when nobody answers the second question."""

    async def scenario():
        signed_in, reopen, unanswered = asyncio.Event(), asyncio.Event(), asyncio.Event()

        async def runner(window):
            window.waiting("example.com")
            await signed_in.wait()
            window.saving()
            await reopen.wait()
            assert window.reopen(60)
            await unanswered.wait()
            window.saving()
            return {"files": ["fetched before"]}

        windows = no_display(Windows(runner))
        relay = Relay(LocalBackend(windows, tmp_path), "https://app.example.com/connect")
        async with relay.lifespan():
            link = relay.create("alice")
            await asyncio.to_thread(relay.start, link, "desktop")
            await until(lambda: link.state == "waiting")
            window = next(iter(windows._windows.values()))
            if seen == "waiting":
                link.next_poll = float("inf")  # the relay sees nothing of what follows
            signed_in.set()
            if seen != "waiting":
                await until(lambda: link.state == "saving")
            if seen == "saving":
                link.next_poll = float("inf")
            reopen.set()
            await until(lambda: link.reopened if seen == "reopened" else window.reopened)
        unanswered.set()
        await until(lambda: window.ended_at is not None)
        assert (window.state, window.result) == ("signed_in", {"files": ["fetched before"]})

    asyncio.run(scenario())


def kept_runner(go):
    async def runner(window):
        window.waiting("example.com")
        await go.wait()
        window.saving()
        return {"files": ["fetched before"]}

    return runner


@pytest.mark.parametrize("lost", [False, True])
def test_a_window_left_to_its_runner_stays_so_whatever_follows_it_later(tmp_path, lost):
    """Unseen by the relay it reopened: a poll already queued at the stop, or the next lifespan, sees it only then."""

    async def scenario():
        go, now = asyncio.Event(), [100.0]
        windows = no_display(Windows(kept_runner(go)))
        backend = LocalBackend(windows, tmp_path)
        relay = Relay(
            backend,
            "https://app.example.com/connect",
            on_signed_in=lambda link, session: "connected",
            clock=lambda: now[0],
        )
        state = backend.state
        async with relay.lifespan():
            link = relay.create("alice")
            await asyncio.to_thread(relay.start, link, "desktop")
            await until(lambda: link.state == "waiting")
            window = next(iter(windows._windows.values()))
            window.saving()
            assert window.reopen(120)
            if lost:  # the stopping relay cancels, but never learns what became of the window
                backend.state = lambda window_id: (_ for _ in ()).throw(LoginUnavailable("unreachable"))
        backend.state = state
        now[0] += 10
        await asyncio.to_thread(relay.tick)
        assert not window.cancelled.is_set()
        async with relay.lifespan():
            now[0] += 10
            await until(lambda: link.reopened and not link.closing)
            assert not window.cancelled.is_set()
            now[0] = link.expires + 1  # its runner is followed to the end all the same
            await until(lambda: link.id not in relay._links)
            go.set()
            await until(lambda: window.ended_at is not None)
            now[0] += 10
            await until(lambda: link.state == "connected")

    asyncio.run(scenario())


def test_the_person_can_still_cancel_a_reopened_window(tmp_path):
    async def scenario():
        windows = no_display(Windows(kept_runner(asyncio.Event())))
        relay = Relay(LocalBackend(windows, tmp_path), "https://app.example.com/connect")
        async with relay.lifespan():
            link = relay.create("alice")
            await asyncio.to_thread(relay.start, link, "desktop")
            window = next(iter(windows._windows.values()))
            await until(lambda: window.state == "waiting")
            window.saving()
            assert window.reopen(60)
            await until(lambda: link.reopened)
            await asyncio.to_thread(relay.cancel, link)
            assert window.cancelled.is_set()

    asyncio.run(scenario())


@pytest.mark.parametrize("stopping", [False, True])
@pytest.mark.parametrize("over_http", [False, True])
def test_a_service_that_overrides_close_cancels_and_keeps_like_any(tmp_path, stopping, over_http):
    class Existing(Windows):
        async def close(self, window_id, *, cancel_only=False):
            await super().close(window_id, cancel_only=cancel_only)

    windows = no_display(Existing(forever))
    with TestClient(build_app(windows, token=TOKEN, novnc_dir=tmp_path)) as http:
        window = windows.get(http.post("/logins", json={}, headers=AUTH).json()["id"])
        window.saving()
        assert window.reopen(60)
        if over_http:
            query = "?keep_reopened=1" if stopping else ""
            assert http.post(f"/logins/{window.id}/cancel{query}", headers=AUTH).status_code == 204
        else:
            backend = http.portal.call(LocalBackend, windows, tmp_path)
            backend.close(window.id, cancel_only=True, keep_reopened=stopping)
        assert window.cancelled.is_set() is not stopping


@pytest.mark.parametrize("hanging", ["close", "state"])
def test_a_relay_stops_in_time_and_still_cancels_when_the_login_service_hangs(monkeypatch, hanging):
    monkeypatch.setattr("signin_window.relay.STOP_WAIT", 0.2)
    release, entered = threading.Event(), threading.Event()

    class Hanging(Backend):
        def state(self, window_id):
            if hanging == "state" and entered.is_set():
                release.wait(0.5)
            return super().state(window_id)

        def close(self, window_id, *, cancel_only=False):
            self.closed.append(time.monotonic())
            if hanging == "close":
                release.wait(5)

    async def scenario():
        backend = Hanging()
        relay = Relay(backend, "https://app.example.com/connect")
        async with relay.lifespan():
            link = relay.create("alice")
            await asyncio.to_thread(relay.start, link, "desktop")
            await until(lambda: link.state == "waiting")
            if hanging == "state":  # a poll is under way, holding the link, when the host stops
                entered.set()
                link.next_poll = 0.0
                await until(link.lock.locked)
            leaving = time.monotonic()
        return backend, leaving, time.monotonic()

    backend, leaving, left = asyncio.run(scenario())
    release.set()
    assert backend.closed and backend.closed[0] - leaving < 0.2  # at once, not after the outstanding poll
    assert left - leaving < 2


def host_app(relay, lifespan):
    @contextlib.asynccontextmanager
    async def host(_app):
        if lifespan:
            async with relay.lifespan():
                yield
        else:
            yield

    return Starlette(routes=relay.routes("/connect"), lifespan=host)


def test_a_sign_in_is_kept_after_the_page_closes(caplog):
    stored = []

    class Service(Backend):
        def result(self, window_id):
            return {"cookies": ["ok"]}

    backend = Service()
    relay = Relay(
        backend,
        "https://app.example.com/connect",
        on_signed_in=lambda link, session: stored.append(session) or "connected",
    )
    with TestClient(host_app(relay, True)) as http:
        link = relay.create("alice")
        assert http.post(f"/connect/{link.id}/start", json={}).json()["state"] == "starting"
        backend.live = "signed_in"  # and the page never asks again
        deadline = time.monotonic() + 4
        while link.state != "connected" and time.monotonic() < deadline:
            time.sleep(0.02)
    assert stored == [{"cookies": ["ok"]}] and "lifespan" not in caplog.text


def test_a_host_that_forgot_the_lifespan_is_told_once(caplog):
    relay = Relay(Backend(), "https://app.example.com/connect")
    with TestClient(host_app(relay, False)) as http:
        for key in ("alice", "bob"):
            http.post(f"/connect/{relay.create(key).id}/start", json={})
    assert caplog.text.count("Relay.lifespan() is not running") == 1


def test_a_start_still_in_its_hook_opens_nothing_after_shutdown():
    entered, release = threading.Event(), threading.Event()

    def before_start(link):
        entered.set()
        release.wait(5)

    async def scenario():
        backend = Backend()
        backend.starts = 0
        original = backend.start

        def start(*args, **kwargs):
            backend.starts += 1
            return original(*args, **kwargs)

        backend.start = start
        relay = Relay(backend, "https://app.example.com/connect", before_start=before_start)
        async with relay.lifespan():
            link = relay.create("alice")
            starting = [asyncio.create_task(asyncio.to_thread(relay.start, link, "desktop"))]
            await asyncio.to_thread(entered.wait, 5)
            starting.append(asyncio.create_task(asyncio.to_thread(relay.start, link, "phone")))  # waits for the link
            await asyncio.sleep(0.05)
        release.set()
        await asyncio.gather(*starting)
        assert backend.starts == 0 and link.state == "ready"
        await asyncio.to_thread(relay.start, link, "desktop")  # a later start of the same process still works
        assert backend.starts == 1

    asyncio.run(scenario())


def test_an_outstanding_poll_does_not_cancel_again_during_shutdown(monkeypatch):
    monkeypatch.setattr("signin_window.relay.STOP_WAIT", 0.1)
    polling, release = threading.Event(), threading.Event()

    class Slow(Backend):
        armed = False

        def state(self, window_id):
            seen = super().state(window_id)  # observed "waiting" before the shutdown
            if self.armed:
                polling.set()
                release.wait(5)
            return seen

        def close(self, window_id, *, cancel_only=False):
            self.closed.append(threading.current_thread().name)
            release.set()
            time.sleep(0.5)

    async def scenario():
        backend = Slow()
        relay = Relay(backend, "https://app.example.com/connect")
        async with relay.lifespan():
            link = relay.create("alice")
            await asyncio.to_thread(relay.start, link, "desktop")
            await until(lambda: link.state == "waiting")
            backend.armed, link.next_poll = True, 0.0
            await asyncio.to_thread(polling.wait, 5)
            leaving = time.monotonic()
        return backend.closed, time.monotonic() - leaving

    closed, took = asyncio.run(scenario())
    assert not any("AnyIO" in name for name in closed) and took < 0.4


def test_a_link_says_it_is_starting_while_the_service_opens_the_window():
    backend = Backend()
    backend.gate = threading.Event()
    relay = Relay(backend, "https://app.example.com/connect")
    link = relay.create("alice")
    starting = threading.Thread(target=relay.start, args=(link, "desktop"))
    starting.start()
    with contextlib.suppress(AssertionError):
        asyncio.run(until(lambda: link.state == "starting", 1))
    assert link.public()["state"] == "starting"
    backend.gate.set()
    starting.join()
    assert link.window_id


@pytest.mark.parametrize("reply", [KeyError("id"), {}, None])
def test_a_broken_start_reply_does_not_leave_the_link_starting(reply):
    class Broken(Backend):
        calls = 0

        def start(self, layout="desktop", **params):
            self.calls += 1
            if self.calls > 1:
                return super().start(layout, **params)
            if isinstance(reply, Exception):
                raise reply
            return reply

    relay = Relay(Broken(), "https://app.example.com/connect")
    link = relay.create("alice")
    with pytest.raises((KeyError, AttributeError, TypeError)):
        relay.start(link, "desktop")
    assert link.state == "failed"
    relay.start(link, "desktop")
    assert link.window_id == "w" * 20


def test_refused_guesses_keep_nothing_and_one_address_cannot_use_up_everyones():
    misses = Misses()
    for _ in range(5000):
        misses.record("a", 1.0)
    assert misses.by_address == {"a": MISSES_PER_ADDRESS} and len(misses.total) == MISSES_PER_ADDRESS
    assert not misses.allowed("a", 1.0) and misses.allowed("b", 1.0)
    for i in range(5000):
        misses.record(f"c{i}", 1.0)
        misses.allowed(f"d{i}", 1.0)
    assert len(misses.total) == MISSES_TOTAL and len(misses.by_address) <= MISSES_TOTAL
    assert not misses.allowed("e", 1.0)
    assert misses.allowed("a", 1.0 + MISS_WINDOW + 1) and not misses.total and not misses.by_address


# -- trying again -----------------------------------------------------------------------------------------------------


class Refusing(Backend):
    """Refuses starts with ``error`` until it is cleared, and counts what it was asked for."""

    def __init__(self, error=None):
        super().__init__()
        self.error, self.asked = error, 0

    def start(self, layout="desktop", **params):
        self.asked += 1
        if self.error is not None:
            raise self.error("refused")
        return super().start(layout, **params)


def pressing(backend, **kwargs):
    """A link's page, and what one press of its button answers."""
    relay = Relay(backend, "https://app.example.com/connect", **kwargs)
    link = relay.create("alice")
    client = TestClient(relay.app(), base_url="https://app.example.com")
    return link, lambda: client.post(f"/{link.id}/start", json={"layout": "desktop"}).json()["state"]


def test_a_busy_refusal_uses_up_none_of_a_links_windows():
    backend = Refusing(LoginBusy)
    link, press = pressing(backend, max_starts=2)
    assert [press() for _ in range(9)] == ["busy"] * 9
    assert backend.asked == 9, "every press asks the login service again"
    backend.error = None  # the slot is free
    assert press() in ("starting", "waiting")
    assert link.starts == 1


def test_a_link_still_opens_no_more_than_its_windows():
    backend = Refusing()
    link, press = pressing(backend, max_starts=2)
    for _ in range(2):
        press()
        link.state = "cancelled"
    backend.error = LoginBusy
    press()
    assert backend.asked == 2


def test_a_start_whose_reply_was_lost_may_have_opened_a_window_and_counts():
    backend = Refusing(LoginUnavailable)
    link, press = pressing(backend, max_starts=2)
    assert [press() for _ in range(4)] == ["failed"] * 4
    assert backend.asked == link.starts == 2


@pytest.mark.parametrize(
    ("body", "error"), [(b'{"error": "busy"}', LoginBusy), (b"{}", LoginUnavailable), (b"", LoginUnavailable)]
)
def test_only_the_services_own_answer_means_busy(monkeypatch, body, error):
    """A proxy's 503 may have swallowed the reply to a start that did open a window."""
    client = LoginClient("http://login.example:8080", TOKEN)
    monkeypatch.setattr(client, "_raw", lambda *args, **kwargs: (503, body, "application/json"))
    with pytest.raises(error):
        client.start()


def test_a_used_up_link_keeps_the_outcome_its_application_stored():
    link, press = pressing(Refusing(), max_starts=1)
    press()
    link.state = "verifying"
    assert press() == "verifying" and link.state == "verifying"


def test_a_start_that_is_used_up_leaves_an_open_window_alone():
    backend = Refusing()
    link, press = pressing(backend, max_starts=1)
    press()
    link.state = "waiting"
    assert press() == "waiting"
    link.state = "connected"
    assert press() == "connected"
