import subprocess
import sys
import time
from pathlib import Path

import pytest

from autoavd.config import Settings
from autoavd.emulator import list_avds, start_emulator_background, stop_tracked_emulator
from autoavd.errors import AutoAvdError


def _settings(tmp_path: Path, **overrides: object) -> Settings:
    return Settings(
        _env_file=None,
        emulator_log_path=tmp_path / "emulator.log",
        emulator_pid_file=tmp_path / "emulator.pid",
        **overrides,
    )


def _fake_emulator_binary(tmp_path: Path, script_body: str) -> str:
    script = tmp_path / "fake-emulator"
    script.write_text(f"#!/bin/sh\n{script_body}\n")
    script.chmod(0o755)
    return str(script)


# --- list_avds ---------------------------------------------------------------


def test_list_avds_parses_one_per_line(tmp_path: Path) -> None:
    binary = _fake_emulator_binary(tmp_path, "echo autoavd-test; echo other-avd")
    settings = _settings(tmp_path, emulator_binary=binary)

    assert list_avds(settings) == ["autoavd-test", "other-avd"]


def test_list_avds_raises_autoavd_error_on_nonzero_exit(tmp_path: Path) -> None:
    binary = _fake_emulator_binary(tmp_path, "echo 'boom' >&2; exit 1")
    settings = _settings(tmp_path, emulator_binary=binary)

    with pytest.raises(AutoAvdError, match="boom"):
        list_avds(settings)


def test_list_avds_expands_environment_variables_in_binary_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """.env files are never shell-expanded, so EMULATOR_BINARY=%LOCALAPPDATA%\\
    ...\\emulator.exe needs os.path.expandvars to resolve it before subprocess
    sees it. %VAR% expansion is Windows-only (ntpath.expandvars) and can't be
    exercised on this POSIX test machine, so this checks the cross-platform
    $VAR form instead - same expandvars() call path."""
    binary = _fake_emulator_binary(tmp_path, "echo autoavd-test")
    monkeypatch.setenv("AUTOAVD_TEST_EMULATOR_DIR", str(tmp_path))
    settings = _settings(tmp_path, emulator_binary="$AUTOAVD_TEST_EMULATOR_DIR/fake-emulator")
    assert settings.emulator_binary != binary  # sanity: still unexpanded on the model

    assert list_avds(settings) == ["autoavd-test"]


def test_list_avds_raises_autoavd_error_when_binary_missing(tmp_path: Path) -> None:
    settings = _settings(tmp_path, emulator_binary=str(tmp_path / "does-not-exist"))

    with pytest.raises(AutoAvdError):
        list_avds(settings)


# --- start_emulator_background -------------------------------------------------


def test_start_emulator_background_writes_pid_file_and_log(tmp_path: Path) -> None:
    binary = _fake_emulator_binary(tmp_path, "sleep 30")
    settings = _settings(tmp_path, emulator_binary=binary, emulator_extra_args="")

    process = start_emulator_background(settings, "autoavd-test")
    try:
        assert settings.emulator_pid_file.read_text(encoding="utf-8").strip() == str(process.pid)
        assert settings.emulator_log_path.exists()
    finally:
        process.kill()
        process.wait(timeout=5)


def test_start_emulator_background_passes_avd_name_and_extra_args(tmp_path: Path) -> None:
    captured = tmp_path / "captured-args.txt"
    binary = _fake_emulator_binary(tmp_path, f'echo "$@" > {captured}; sleep 30')
    settings = _settings(
        tmp_path,
        emulator_binary=binary,
        emulator_extra_args="-no-snapshot-load -writable-system",
    )

    process = start_emulator_background(settings, "autoavd-test")
    try:
        deadline = time.time() + 5
        while not captured.exists() and time.time() < deadline:
            time.sleep(0.05)
        assert captured.read_text(encoding="utf-8").strip() == (
            "-avd autoavd-test -no-snapshot-load -writable-system"
        )
    finally:
        process.kill()
        process.wait(timeout=5)


def test_start_emulator_background_expands_environment_variables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured = tmp_path / "captured-args.txt"
    binary = _fake_emulator_binary(tmp_path, f'echo "$@" > {captured}; sleep 30')
    monkeypatch.setenv("AUTOAVD_TEST_EXTRA_FLAG", "-writable-system")
    settings = _settings(
        tmp_path, emulator_binary=binary, emulator_extra_args="$AUTOAVD_TEST_EXTRA_FLAG"
    )

    process = start_emulator_background(settings, "autoavd-test")
    try:
        deadline = time.time() + 5
        while not captured.exists() and time.time() < deadline:
            time.sleep(0.05)
        assert captured.read_text(encoding="utf-8").strip() == "-avd autoavd-test -writable-system"
    finally:
        process.kill()
        process.wait(timeout=5)


def test_start_emulator_background_raises_autoavd_error_when_binary_missing(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path, emulator_binary=str(tmp_path / "does-not-exist"))

    with pytest.raises(AutoAvdError):
        start_emulator_background(settings, "autoavd-test")


# --- stop_tracked_emulator ----------------------------------------------------


def test_stop_tracked_emulator_returns_false_when_no_pid_file(tmp_path: Path) -> None:
    settings = _settings(tmp_path)

    assert stop_tracked_emulator(settings) is False


def test_stop_tracked_emulator_kills_a_real_tracked_process(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    settings.emulator_pid_file.write_text(str(process.pid), encoding="utf-8")

    try:
        result = stop_tracked_emulator(settings)
        process.wait(timeout=5)

        assert result is True
        assert not settings.emulator_pid_file.exists()
        assert process.poll() is not None
    finally:
        if process.poll() is None:
            process.kill()


def test_stop_tracked_emulator_clears_a_stale_pid_file(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    process = subprocess.Popen([sys.executable, "-c", "pass"])
    process.wait(timeout=5)
    settings.emulator_pid_file.write_text(str(process.pid), encoding="utf-8")

    result = stop_tracked_emulator(settings)

    assert result is True
    assert not settings.emulator_pid_file.exists()
