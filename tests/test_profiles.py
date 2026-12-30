"""A Python lease holder dying must not authorize stealing a live browser."""

from __future__ import annotations

import os
import select
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from signin_window.automation.profiles import (
    OwnedBrowserProcess,
    prepare_profile,
)
from signin_window.automation.profiles import ProfileError as BrowserRuntimeError


def singleton(profile: Path, pid: int, hostname: str | None = None) -> None:
    profile.mkdir(exist_ok=True)
    (profile / "SingletonLock").symlink_to(f"{hostname or socket.gethostname()}-{pid}")
    (profile / "SingletonSocket").symlink_to("/tmp/absent-profile-fixture/socket")
    (profile / "SingletonCookie").symlink_to("test-cookie")


def test_dead_local_browser_recovers_only_singleton_artifacts(tmp_path: Path) -> None:
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    child.wait(timeout=5)
    singleton(tmp_path, child.pid)
    cookies = tmp_path / "Cookies"
    cookies.write_bytes(b"DO_NOT_REPLACE_SESSION")

    assert prepare_profile(tmp_path) is True

    assert not (tmp_path / "SingletonLock").is_symlink()
    assert cookies.read_bytes() == b"DO_NOT_REPLACE_SESSION"
    assert (tmp_path / ".signin-singleton-recovery/SingletonLock").is_symlink()
    assert prepare_profile(tmp_path) is False


def _metrics(profile: Path) -> tuple[Path, Path, Path, Path]:
    metrics = profile / "BrowserMetrics"
    metrics.mkdir(parents=True, exist_ok=True)
    old = metrics / "BrowserMetrics-6700AAAA-1.pma"
    old.write_bytes(b"histograms")
    deferred = profile / "DeferredBrowserMetrics"
    deferred.mkdir(exist_ok=True)
    pending = deferred / "BrowserMetrics-6700BBBB-2.pma"
    pending.write_bytes(b"histograms")
    outside = profile.parent / f"{profile.name}-outside.pma"
    outside.write_bytes(b"not ours")
    (metrics / "linked.pma").symlink_to(outside)
    spare = profile / "BrowserMetrics-spare.pma"
    spare.write_bytes(b"spare")
    return old, pending, outside, spare


@pytest.mark.parametrize("owner", ["none", "dead"])
def test_launch_preparation_prunes_only_browser_metrics(tmp_path: Path, owner: str) -> None:
    profile = tmp_path / "profile"
    profile.mkdir()
    if owner == "dead":
        child = subprocess.Popen([sys.executable, "-c", "pass"])
        child.wait(timeout=5)
        singleton(profile, child.pid)
    cookies = profile / "Default" / "Cookies"
    cookies.parent.mkdir()
    cookies.write_bytes(b"DO_NOT_REPLACE_SESSION")
    old, pending, outside, spare = _metrics(profile)

    assert prepare_profile(profile) is (owner == "dead")

    assert not old.exists()
    assert not pending.exists()
    assert (profile / "BrowserMetrics" / "linked.pma").is_symlink()
    # Session state, the reused spare file and symlinks (and their targets)
    # stay intact.
    assert cookies.read_bytes() == b"DO_NOT_REPLACE_SESSION"
    assert outside.read_bytes() == b"not ours"
    assert spare.read_bytes() == b"spare"


def test_a_live_owner_keeps_its_metrics(tmp_path: Path) -> None:
    singleton(tmp_path, os.getpid())
    old, pending, _outside, _spare = _metrics(tmp_path)

    with pytest.raises(BrowserRuntimeError, match="profile_in_use"):
        prepare_profile(tmp_path)

    assert old.exists()
    assert pending.exists()


def test_foreign_container_owner_is_not_assumed_dead(tmp_path: Path) -> None:
    singleton(tmp_path, 123, "removed-container")

    with pytest.raises(BrowserRuntimeError, match="profile_owner_unverified"):
        prepare_profile(tmp_path)

    assert os.readlink(tmp_path / "SingletonLock") == "removed-container-123"
    assert not (tmp_path / ".signin-singleton-recovery").exists()


def test_parent_exit_does_not_make_its_surviving_browser_stale(tmp_path: Path) -> None:
    # Separate parent deliberately exits without waiting for its browser.
    parent = subprocess.run(
        [
            sys.executable,
            "-c",
            """
import subprocess, sys
p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print(p.pid)
""",
        ],
        capture_output=True,
        text=True,
        timeout=5,
        check=True,
    )
    pid = int(parent.stdout)
    try:
        singleton(tmp_path, pid)
        with pytest.raises(BrowserRuntimeError, match="profile_in_use"):
            prepare_profile(tmp_path)
        assert (tmp_path / "SingletonLock").is_symlink()
    finally:
        os.kill(pid, 9)


def test_unexpected_singleton_file_is_preserved(tmp_path: Path) -> None:
    singleton(tmp_path, 123, "unknown")
    (tmp_path / "SingletonSocket").unlink()
    (tmp_path / "SingletonSocket").write_text("unexpected file")
    with pytest.raises(BrowserRuntimeError):
        prepare_profile(tmp_path)
    assert (tmp_path / "SingletonSocket").read_text() == "unexpected file"


def test_owned_browser_is_reaped_when_driver_cleanup_fails(tmp_path: Path) -> None:
    child = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import time; print('ready', flush=True); time.sleep(60)",
            f"--user-data-dir={tmp_path}",
        ],
        stdout=subprocess.PIPE,
    )
    try:
        # Exercise cleanup of a started child, not its interpreter startup.
        assert child.stdout is not None
        assert select.select([child.stdout], [], [], 5)[0]
        assert child.stdout.readline() == b"ready\n"
        singleton(tmp_path, child.pid)
        owner = OwnedBrowserProcess.capture(tmp_path)
        assert owner is not None
        try:
            assert owner.stop_if_alive() is True
            assert owner.exited()
        finally:
            owner.close()
        child.wait(timeout=5)
        assert prepare_profile(tmp_path) is True
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)
        assert child.stdout is not None
        child.stdout.close()


def test_live_unrelated_pid_is_never_adopted_or_signalled(tmp_path: Path) -> None:
    singleton(tmp_path, os.getpid())
    with pytest.raises(BrowserRuntimeError, match="profile_owner_unverified"):
        OwnedBrowserProcess.capture(tmp_path)


def test_profile_symlink_is_rejected(tmp_path: Path) -> None:
    actual = tmp_path / "actual"
    actual.mkdir()
    profile = tmp_path / "profile"
    profile.symlink_to(actual, target_is_directory=True)
    with pytest.raises(BrowserRuntimeError, match="profile_invalid"):
        prepare_profile(profile)


def test_capture_returns_none_and_closes_pidfd_when_cmdline_disappears(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    singleton(tmp_path, os.getpid())
    closed: list[int] = []
    real_close = OwnedBrowserProcess.close

    def track_close(self: OwnedBrowserProcess) -> None:
        closed.append(self._descriptor)
        real_close(self)

    monkeypatch.setattr(OwnedBrowserProcess, "close", track_close)
    real_read_bytes = Path.read_bytes

    def disappearing_cmdline(self: Path) -> bytes:
        if self == Path(f"/proc/{os.getpid()}/cmdline"):
            raise FileNotFoundError(str(self))
        return real_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", disappearing_cmdline)
    assert OwnedBrowserProcess.capture(tmp_path) is None
    assert len(closed) == 1 and closed[0] >= 0


def test_capture_returns_none_and_closes_pidfd_for_zombie_empty_cmdline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    singleton(tmp_path, os.getpid())
    closed: list[int] = []
    real_close = OwnedBrowserProcess.close

    def track_close(self: OwnedBrowserProcess) -> None:
        closed.append(self._descriptor)
        real_close(self)

    monkeypatch.setattr(OwnedBrowserProcess, "close", track_close)
    real_read_bytes = Path.read_bytes
    exited_calls = 0

    def fake_exited(self: OwnedBrowserProcess, timeout: float = 0) -> bool:
        nonlocal exited_calls
        exited_calls += 1
        # First check (before cmdline read) sees process not yet exited;
        # second check (after empty cmdline read) sees process has exited.
        return exited_calls >= 2

    def empty_cmdline(self: Path) -> bytes:
        if self == Path(f"/proc/{os.getpid()}/cmdline"):
            return b""
        return real_read_bytes(self)

    monkeypatch.setattr(OwnedBrowserProcess, "exited", fake_exited)
    monkeypatch.setattr(Path, "read_bytes", empty_cmdline)
    assert OwnedBrowserProcess.capture(tmp_path) is None
    assert len(closed) == 1 and closed[0] >= 0


def test_capture_raises_unverified_and_closes_pidfd_on_cmdline_permission_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    singleton(tmp_path, os.getpid())
    closed: list[int] = []
    real_close = OwnedBrowserProcess.close

    def track_close(self: OwnedBrowserProcess) -> None:
        closed.append(self._descriptor)
        real_close(self)

    monkeypatch.setattr(OwnedBrowserProcess, "close", track_close)
    real_read_bytes = Path.read_bytes

    def denied_cmdline(self: Path) -> bytes:
        if self == Path(f"/proc/{os.getpid()}/cmdline"):
            raise PermissionError(str(self))
        return real_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", denied_cmdline)
    with pytest.raises(BrowserRuntimeError, match="profile_owner_unverified"):
        OwnedBrowserProcess.capture(tmp_path)
    assert len(closed) == 1 and closed[0] >= 0
