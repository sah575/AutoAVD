import subprocess
from pathlib import Path

import pytest

from autoavd.adb import AdbClient
from autoavd.config import Settings
from autoavd.errors import AdbCommandError, AdbTimeoutError, DeviceFrozenError

_Result = subprocess.CompletedProcess[bytes]


def _settings(**overrides: object) -> Settings:
    return Settings(_env_file=None, **overrides)


def _client(tmp_path: Path) -> AdbClient:
    return AdbClient(_settings(audit_log_path=tmp_path / "audit.jsonl"))


def _scoped_client(tmp_path: Path, serial: str = "emulator-5554") -> AdbClient:
    return AdbClient(
        _settings(audit_log_path=tmp_path / "audit.jsonl"),
        device_serial=serial,
    )


def _completed(stdout: str = "", stderr: str = "", returncode: int = 0) -> _Result:
    return subprocess.CompletedProcess(
        args=["adb"], returncode=returncode, stdout=stdout.encode(), stderr=stderr.encode()
    )


def test_adb_version_returns_first_line(tmp_path: Path) -> None:
    client = _client(tmp_path)
    client._run = lambda args, timeout=None: _completed(  # type: ignore[method-assign]
        "Android Debug Bridge version 1.0.41\nVersion 34.0.4-random\n"
    )

    assert client.adb_version() == "Android Debug Bridge version 1.0.41"


def test_list_devices_parses_serial_and_state(tmp_path: Path) -> None:
    client = _client(tmp_path)
    client._run = lambda args, timeout=None: _completed(  # type: ignore[method-assign]
        "List of devices attached\nemulator-5554\tdevice\nR3CX10ABCDE\tunauthorized\n\n"
    )

    assert client.list_devices() == [
        ("emulator-5554", "device"),
        ("R3CX10ABCDE", "unauthorized"),
    ]


def test_root_combines_stdout_and_stderr(tmp_path: Path) -> None:
    client = _client(tmp_path)
    client._run = lambda args, timeout=None: _completed(  # type: ignore[method-assign]
        "restarting adbd as root\n", ""
    )

    assert client.root() == "restarting adbd as root"


def test_shell_id_strips_whitespace(tmp_path: Path) -> None:
    client = _client(tmp_path)
    client._run = lambda args, timeout=None: _completed(  # type: ignore[method-assign]
        "uid=0(root) gid=0(root)\n"
    )

    assert client.shell_id() == "uid=0(root) gid=0(root)"


def test_disable_verity_output_is_returned_verbatim(tmp_path: Path) -> None:
    client = _client(tmp_path)
    client._run = lambda args, timeout=None: _completed(  # type: ignore[method-assign]
        "verity is already disabled\n"
    )

    assert client.disable_verity() == "verity is already disabled"


def test_remount_output_is_returned_verbatim(tmp_path: Path) -> None:
    client = _client(tmp_path)
    client._run = lambda args, timeout=None: _completed(  # type: ignore[method-assign]
        "remount succeeded\n"
    )

    assert client.remount() == "remount succeeded"


def test_get_and_set_global_setting(tmp_path: Path) -> None:
    client = _client(tmp_path)
    seen_args: list[list[str]] = []

    def fake_run(args: list[str], timeout: float | None = None) -> _Result:
        seen_args.append(args)
        return _completed("10.0.2.2:8080\n")

    client._run = fake_run  # type: ignore[method-assign]
    client.set_global_setting("http_proxy", "10.0.2.2:8080")
    value = client.get_global_setting("http_proxy")

    assert value == "10.0.2.2:8080"
    assert seen_args[0] == ["shell", "settings", "put", "global", "http_proxy", "10.0.2.2:8080"]
    assert seen_args[1] == ["shell", "settings", "get", "global", "http_proxy"]


def test_wait_for_device_passes_custom_timeout_through(tmp_path: Path) -> None:
    client = _client(tmp_path)
    seen_timeout: list[float | None] = []

    def fake_run(args: list[str], timeout: float | None = None) -> _Result:
        seen_timeout.append(timeout)
        return _completed("")

    client._run = fake_run  # type: ignore[method-assign]
    client.wait_for_device(90.0)

    assert seen_timeout == [90.0]


def test_wait_for_boot_completed_returns_once_property_reports_1(tmp_path: Path) -> None:
    client = _client(tmp_path)
    responses = iter(["0\n", "0\n", "1\n"])

    def fake_run(args: list[str], timeout: float | None = None) -> _Result:
        return _completed(next(responses))

    client._run = fake_run  # type: ignore[method-assign]
    client.wait_for_boot_completed(5.0, poll_interval_seconds=0.001)


def test_wait_for_boot_completed_raises_on_timeout(tmp_path: Path) -> None:
    client = _client(tmp_path)
    client._run = lambda args, timeout=None: _completed("0\n")  # type: ignore[method-assign]

    with pytest.raises(AdbTimeoutError):
        client.wait_for_boot_completed(0.01, poll_interval_seconds=0.005)


def test_missing_adb_binary_raises_adb_command_error_not_oserror(tmp_path: Path) -> None:
    client = AdbClient(
        _settings(
            adb_binary="definitely-not-a-real-adb-binary",
            audit_log_path=tmp_path / "audit.jsonl",
        )
    )

    try:
        client.adb_version()
    except AdbCommandError as exc:
        assert "could not run" in str(exc)
    else:
        raise AssertionError("expected AdbCommandError")


def test_command_failure_message_includes_stdout_not_just_stderr(tmp_path: Path) -> None:
    """Some adb-shelled-out commands (e.g. toolbox/busybox `ping`) write their
    actual failure reason to stdout, not stderr - the error message must not
    silently drop it."""
    script = tmp_path / "fake-adb"
    script.write_text(
        "#!/bin/sh\necho 'sendto: Network is unreachable'\nexit 1\n"
    )
    script.chmod(0o755)
    client = AdbClient(
        _settings(adb_binary=str(script), audit_log_path=tmp_path / "audit.jsonl")
    )

    with pytest.raises(AdbCommandError, match="Network is unreachable"):
        client.adb_version()


def test_ping_returns_combined_output(tmp_path: Path) -> None:
    client = _client(tmp_path)
    seen_args: list[list[str]] = []

    def fake_run(args: list[str], timeout: float | None = None) -> _Result:
        seen_args.append(args)
        return _completed("1 packets transmitted, 1 received")

    client._run = fake_run  # type: ignore[method-assign]

    output = client.ping("8.8.8.8")

    assert output == "1 packets transmitted, 1 received"
    assert seen_args == [["shell", "ping", "-c", "1", "-W", "2", "8.8.8.8"]]


def test_ping_raises_on_unreachable_host(tmp_path: Path) -> None:
    client = _client(tmp_path)

    def fake_run(args: list[str], timeout: float | None = None) -> _Result:
        raise AdbCommandError("adb command failed (exit 1): ping: unknown host")

    client._run = fake_run  # type: ignore[method-assign]

    try:
        client.ping("8.8.8.8")
    except AdbCommandError:
        pass
    else:
        raise AssertionError("expected AdbCommandError")


def test_install_apk_uses_reinstall_flag_and_install_timeout(tmp_path: Path) -> None:
    client = _client(tmp_path)
    seen_args: list[list[str]] = []
    seen_timeout: list[float | None] = []

    def fake_run(args: list[str], timeout: float | None = None) -> _Result:
        seen_args.append(args)
        seen_timeout.append(timeout)
        return _completed("Success\n")

    client._run = fake_run  # type: ignore[method-assign]
    apk_path = tmp_path / "sample.apk"

    output = client.install_apk(apk_path)

    assert output == "Success"
    assert seen_args == [["install", "-r", str(apk_path)]]
    assert seen_timeout == [client._settings.adb_install_timeout_seconds]


def test_push_file_uses_adb_push(tmp_path: Path) -> None:
    client = _client(tmp_path)
    seen_args: list[list[str]] = []
    client._run = lambda args, timeout=None: (  # type: ignore[method-assign]
        seen_args.append(args) or _completed()
    )
    local = tmp_path / "cert.pem"

    client.push_file(local, "/sdcard/cert.pem")

    assert seen_args == [["push", str(local), "/sdcard/cert.pem"]]


def test_copy_file_uses_shell_cp(tmp_path: Path) -> None:
    client = _client(tmp_path)
    seen_args: list[list[str]] = []
    client._run = lambda args, timeout=None: (  # type: ignore[method-assign]
        seen_args.append(args) or _completed()
    )

    client.copy_file("/sdcard/cert.pem", "/system/etc/security/cacerts/cert.pem")

    assert seen_args == [
        ["shell", "cp", "/sdcard/cert.pem", "/system/etc/security/cacerts/cert.pem"]
    ]


def test_chmod_uses_shell_chmod(tmp_path: Path) -> None:
    client = _client(tmp_path)
    seen_args: list[list[str]] = []
    client._run = lambda args, timeout=None: (  # type: ignore[method-assign]
        seen_args.append(args) or _completed()
    )

    client.chmod("/system/etc/security/cacerts/cert.pem", "644")

    assert seen_args == [["shell", "chmod", "644", "/system/etc/security/cacerts/cert.pem"]]


def test_restorecon_uses_shell_restorecon(tmp_path: Path) -> None:
    client = _client(tmp_path)
    seen_args: list[list[str]] = []
    client._run = lambda args, timeout=None: (  # type: ignore[method-assign]
        seen_args.append(args) or _completed()
    )

    client.restorecon("/system/etc/security/cacerts/cert.pem")

    assert seen_args == [
        ["shell", "restorecon", "-v", "/system/etc/security/cacerts/cert.pem"]
    ]


def test_root_raises_actionable_error_when_adb_command_fails(tmp_path: Path) -> None:
    client = _client(tmp_path)

    def fake_run(args: list[str], timeout: float | None = None) -> _Result:
        raise AdbCommandError("adb command failed (exit 1): root: no devices/emulators found")

    client._run = fake_run  # type: ignore[method-assign]

    try:
        client.root()
    except AdbCommandError as exc:
        assert "no devices" in str(exc)
    else:
        raise AssertionError("expected AdbCommandError")


def test_device_serial_property_reflects_constructor_arg(tmp_path: Path) -> None:
    assert _client(tmp_path).device_serial is None
    assert _scoped_client(tmp_path, "emulator-5556").device_serial == "emulator-5556"


def test_emu_avd_name_strips_ok_trailer(tmp_path: Path) -> None:
    client = _client(tmp_path)
    seen_args: list[list[str]] = []

    def fake_run(args: list[str], timeout: float | None = None) -> _Result:
        seen_args.append(args)
        return _completed("Pixel_6\nOK\n")

    client._run = fake_run  # type: ignore[method-assign]

    assert client.emu_avd_name() == "Pixel_6"
    assert seen_args == [["emu", "avd", "name"]]


def test_emu_avd_name_raises_on_empty_output(tmp_path: Path) -> None:
    client = _client(tmp_path)
    client._run = lambda args, timeout=None: _completed("")  # type: ignore[method-assign]

    with pytest.raises(AdbCommandError):
        client.emu_avd_name()


def test_wait_for_boot_completed_with_freeze_detection_requires_device_serial(
    tmp_path: Path,
) -> None:
    client = _client(tmp_path)

    with pytest.raises(AdbCommandError, match="device_serial"):
        client.wait_for_boot_completed_with_freeze_detection(5.0)


def test_wait_for_boot_completed_with_freeze_detection_returns_once_ready(
    tmp_path: Path,
) -> None:
    client = _scoped_client(tmp_path)
    boot_responses = iter(["0\n", "1\n"])

    def fake_run(args: list[str], timeout: float | None = None) -> _Result:
        if args == ["devices"]:
            return _completed("List of devices attached\nemulator-5554\tdevice\n\n")
        return _completed(next(boot_responses))

    client._run = fake_run  # type: ignore[method-assign]

    client.wait_for_boot_completed_with_freeze_detection(5.0, poll_interval_seconds=0.001)


def test_wait_for_boot_completed_with_freeze_detection_raises_device_frozen_error(
    tmp_path: Path,
) -> None:
    client = _scoped_client(tmp_path)

    def fake_run(args: list[str], timeout: float | None = None) -> _Result:
        if args == ["devices"]:
            return _completed("List of devices attached\nemulator-5554\toffline\n\n")
        raise AssertionError("boot_completed should not be checked while offline")

    client._run = fake_run  # type: ignore[method-assign]

    with pytest.raises(DeviceFrozenError, match="offline"):
        client.wait_for_boot_completed_with_freeze_detection(
            5.0, offline_freeze_seconds=0.01, poll_interval_seconds=0.005
        )


def test_wait_for_boot_completed_with_freeze_detection_raises_on_plain_timeout(
    tmp_path: Path,
) -> None:
    """Device stays online (state='device') but boot_completed never flips to 1 -
    a genuine slow boot, not a freeze, so this must raise AdbTimeoutError rather
    than DeviceFrozenError."""
    client = _scoped_client(tmp_path)

    def fake_run(args: list[str], timeout: float | None = None) -> _Result:
        if args == ["devices"]:
            return _completed("List of devices attached\nemulator-5554\tdevice\n\n")
        return _completed("0\n")

    client._run = fake_run  # type: ignore[method-assign]

    with pytest.raises(AdbTimeoutError):
        client.wait_for_boot_completed_with_freeze_detection(0.01, poll_interval_seconds=0.005)


def test_adb_binary_expands_environment_variables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADB_BINARY=%LOCALAPPDATA%\\...\\adb.exe (Windows) or $VAR (POSIX) must be
    expanded before subprocess sees it - .env files are read as plain
    KEY=VALUE strings and never passed through a shell."""
    script = tmp_path / "fake-adb"
    script.write_text("#!/bin/sh\necho 'Android Debug Bridge version 1.0.41'\n")
    script.chmod(0o755)
    monkeypatch.setenv("AUTOAVD_TEST_ADB_DIR", str(tmp_path))
    client = AdbClient(
        _settings(
            adb_binary="$AUTOAVD_TEST_ADB_DIR/fake-adb",
            audit_log_path=tmp_path / "audit.jsonl",
        )
    )

    assert client.adb_version() == "Android Debug Bridge version 1.0.41"
