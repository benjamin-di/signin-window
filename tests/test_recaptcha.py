"""Bounded reCAPTCHA image-select solver contracts."""

from __future__ import annotations

from typing import Any

import pytest

from signin_window.automation.plans import VisualPlan, VisualPlanKind
from signin_window.automation.recaptcha import (
    CHALLENGE_SELECTOR,
    PROMPT_SELECTORS,
    TILE_SELECTORS,
    VERIFY_SELECTOR,
    RecaptchaImageSelectSolver,
    _RoundOutcome,
)


class FakeLocator:
    def __init__(
        self,
        *,
        visible: bool = True,
        text: str = "",
        screenshot_bytes: bytes | None = b"png-bytes",
        boxes: list[dict[str, float]] | None = None,
    ) -> None:
        self._visible = visible
        self._text = text
        self._screenshot_bytes = screenshot_bytes
        self._boxes = boxes

    def count(self) -> int:
        if self._boxes is not None:
            return len(self._boxes)
        return 1 if self._visible else 0

    @property
    def first(self) -> FakeLocator:
        return self

    def nth(self, index: int) -> FakeLocator:
        assert self._boxes is not None
        return FakeLocator(visible=self._visible, boxes=[self._boxes[index]])

    def is_visible(self) -> bool:
        return self._visible

    def inner_text(self, timeout: int = 5000) -> str:
        return self._text

    def screenshot(self, timeout: int = 5000) -> bytes | None:
        return self._screenshot_bytes

    def bounding_box(self) -> dict[str, float] | None:
        if self._boxes is None:
            return {"x": 10.0, "y": 10.0, "width": 80.0, "height": 30.0}
        return self._boxes[0]


class FakeFrame:
    def __init__(self, tile_counts: list[int], *, visible: bool = True) -> None:
        self._tile_counts = list(tile_counts)
        self._visible = visible

    def locator(self, selector: str) -> FakeLocator:
        if selector == CHALLENGE_SELECTOR:
            return FakeLocator(visible=self._visible, screenshot_bytes=b"png-bytes")
        if selector in PROMPT_SELECTORS:
            return FakeLocator(visible=self._visible, text="Select all crosswalks")
        if selector == TILE_SELECTORS[0]:
            count = self._tile_counts.pop(0) if len(self._tile_counts) > 1 else self._tile_counts[0]
            boxes = [
                {"x": float((i % 3) * 100), "y": float((i // 3) * 100), "width": 90.0, "height": 90.0}
                for i in range(count)
            ]
            return FakeLocator(visible=self._visible, boxes=boxes)
        if selector == VERIFY_SELECTOR:
            return FakeLocator(visible=self._visible, text="Verify")
        return FakeLocator(visible=False, boxes=[])


class FakePage:
    def wait_for_timeout(self, ms: float) -> None:
        pass


class FakePointer:
    def __init__(self, page: Any, *, fail_on_move: Exception | None = None) -> None:
        self._fail_on_move = fail_on_move
        self.closed = False

    def move(self, x: float, y: float, steps: int = 8) -> None:
        if self._fail_on_move is not None:
            raise self._fail_on_move

    def down(self) -> None:
        pass

    def up(self) -> None:
        pass

    def close(self) -> None:
        self.closed = True


class FixedPlanner:
    def __init__(self, plan: VisualPlan) -> None:
        self._plan = plan

    def plan(self, image: Any, *, companion_images: Any = (), instruction: str, timeout_seconds: float) -> VisualPlan:
        return self._plan


def test_shrinking_tiles_between_stale_and_click_returns_stale_not_index_error() -> None:
    # _tiles() call sequence inside _round():
    # 1. initial tiles -> 9
    # 2. _stale() before planner -> 9
    # 3. _stale() after planner -> 9
    # 4. fresh = self._tiles(frame) -> shrinks to 2 (index 9 would IndexError!)
    frame = FakeFrame([9, 9, 9, 2])
    plan = VisualPlan(kind=VisualPlanKind.GRID, indices=(9,))
    solver = RecaptchaImageSelectSolver(
        page=FakePage(),
        find_frame=lambda _: frame,
        visible=lambda loc: loc.is_visible(),
        planner=FixedPlanner(plan),
        clock=lambda: 0.0,
        pointer_factory=lambda page: FakePointer(page),
        max_rounds=1,
    )

    outcome = solver._round(frame, started=0.0)
    assert outcome is _RoundOutcome.STALE

    # End-to-end solve() also returns False cleanly instead of raising IndexError.
    frame2 = FakeFrame([9, 9, 9, 9, 2])
    solver2 = RecaptchaImageSelectSolver(
        page=FakePage(),
        find_frame=lambda _: frame2,
        visible=lambda loc: loc.is_visible(),
        planner=FixedPlanner(plan),
        clock=lambda: 0.0,
        pointer_factory=lambda page: FakePointer(page),
        max_rounds=1,
    )
    result = solver2.solve()
    assert result is False


def test_solve_returns_false_on_operational_playwright_exception() -> None:
    frame = FakeFrame([9])
    plan = VisualPlan(kind=VisualPlanKind.GRID, indices=(1,))
    error = RuntimeError("Target page, context or browser has been closed")
    solver = RecaptchaImageSelectSolver(
        page=FakePage(),
        find_frame=lambda _: frame,
        visible=lambda loc: loc.is_visible(),
        planner=FixedPlanner(plan),
        clock=lambda: 0.0,
        pointer_factory=lambda page: FakePointer(page, fail_on_move=error),
        max_rounds=1,
    )

    result = solver.solve()
    assert result is False


def test_solve_returns_false_when_frame_lookup_raises_operational_error() -> None:
    def failing_find_frame(_: str) -> Any:
        raise TimeoutError("Frame was detached")

    solver = RecaptchaImageSelectSolver(
        page=FakePage(),
        find_frame=failing_find_frame,
        visible=lambda loc: True,
        planner=FixedPlanner(VisualPlan(kind=VisualPlanKind.GRID, indices=(1,))),
        max_rounds=1,
    )

    result = solver.solve()
    assert result is False


def test_solve_does_not_swallow_keyboard_interrupt() -> None:
    def interrupted_find_frame(_: str) -> Any:
        raise KeyboardInterrupt

    solver = RecaptchaImageSelectSolver(
        page=FakePage(),
        find_frame=interrupted_find_frame,
        visible=lambda loc: True,
        planner=FixedPlanner(VisualPlan(kind=VisualPlanKind.GRID, indices=(1,))),
        max_rounds=1,
    )

    with pytest.raises(KeyboardInterrupt):
        solver.solve()
