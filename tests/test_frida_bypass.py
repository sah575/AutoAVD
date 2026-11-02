from pathlib import Path

import pytest

from autoavd.errors import FridaBypassError
from autoavd.frida_bypass import ensure_frida_server

DEVICE_PATH = "/data/local/tmp/frida16"


class _FakeAdb:
    """Records the adb calls ensure_frida_server makes and lets a test script
    the device's responses (whether frida-server is already present/running)."""

    def __init__(self, *, running_counts: list[int], exists: bool) -> None:
        # One entry per _frida_running() probe, in order.
        self._running_counts = list(running_counts)
        self._exists = exists
        self.rooted = False
        self.pushed: list[tuple[Path, str]] = []
        self.chmodded: list[tuple[str, str]] = []
        self.scripts: list[str] = []

    def root(self) -> str:
        self.rooted = True
        return "adbd is already running as root"

    def file_exists(self, remote_path: str) -> bool:
        return self._exists

    def push_file(self, local: Path, remote: str) -> None:
        self.pushed.append((local, remote))
        self._exists = True

    def chmod(self, path: str, mode: str) -> None:
        self.chmodded.append((path, mode))

    def shell_script(self, script: str) -> str:
        self.scripts.append(script)
        if "grep" in script and "wc -l" in script:
            return str(self._running_counts.pop(0))
        return ""


def test_ensure_frida_server_noop_when_already_running(tmp_path: Path) -> None:
    adb = _FakeAdb(running_counts=[1], exists=True)

    ensure_frida_server(
        adb,  # type: ignore[arg-type]
        server_local=tmp_path / "fs16",
        device_path=DEVICE_PATH,
        on_event=lambda _line: None,
    )

    assert adb.rooted is True
    assert adb.pushed == []
    assert adb.chmodded == []
    # No setenforce / nohup start issued.
    assert not any("nohup" in s for s in adb.scripts)


def test_ensure_frida_server_pushes_and_starts_when_absent(tmp_path: Path) -> None:
    binary = tmp_path / "fs16"
    binary.write_bytes(b"\x7fELF-fake")
    # First probe: not running. Second probe (post-start): running.
    adb = _FakeAdb(running_counts=[0, 1], exists=False)

    ensure_frida_server(
        adb,  # type: ignore[arg-type]
        server_local=binary,
        device_path=DEVICE_PATH,
        on_event=lambda _line: None,
        settle_seconds=0.0,
    )

    assert adb.pushed == [(binary, DEVICE_PATH)]
    assert adb.chmodded == [(DEVICE_PATH, "755")]
    assert any(s == "setenforce 0" for s in adb.scripts)
    assert any("nohup" in s and DEVICE_PATH in s for s in adb.scripts)


def test_ensure_frida_server_skips_push_when_binary_on_device(tmp_path: Path) -> None:
    adb = _FakeAdb(running_counts=[0, 1], exists=True)

    ensure_frida_server(
        adb,  # type: ignore[arg-type]
        server_local=tmp_path / "missing-locally",
        device_path=DEVICE_PATH,
        on_event=lambda _line: None,
        settle_seconds=0.0,
    )

    # Binary already on device -> no local file needed, no push.
    assert adb.pushed == []
    assert any("nohup" in s for s in adb.scripts)


def test_ensure_frida_server_raises_when_local_binary_missing(tmp_path: Path) -> None:
    adb = _FakeAdb(running_counts=[0], exists=False)

    with pytest.raises(FridaBypassError, match="frida-server binary not found"):
        ensure_frida_server(
            adb,  # type: ignore[arg-type]
            server_local=tmp_path / "does-not-exist",
            device_path=DEVICE_PATH,
            on_event=lambda _line: None,
            settle_seconds=0.0,
        )


def test_ensure_frida_server_raises_when_it_does_not_come_up(tmp_path: Path) -> None:
    binary = tmp_path / "fs16"
    binary.write_bytes(b"\x7fELF-fake")
    # Not running before, still not running after start.
    adb = _FakeAdb(running_counts=[0, 0], exists=True)

    with pytest.raises(FridaBypassError, match="did not come up"):
        ensure_frida_server(
            adb,  # type: ignore[arg-type]
            server_local=binary,
            device_path=DEVICE_PATH,
            on_event=lambda _line: None,
            settle_seconds=0.0,
        )
