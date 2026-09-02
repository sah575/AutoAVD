from pathlib import Path

import pytest

from autoavd import device_setup as device_setup_module
from autoavd.config import Settings
from autoavd.device_setup import (
    PrepareApkReport,
    ensure_avd_running,
    install_and_launch_apk,
    prepare_apk_for_burp,
    resolve_running_avd_serial,
    wait_for_new_emulator_serial,
)
from autoavd.errors import AdbCommandError, AdbTimeoutError, AutoAvdError, DeviceFrozenError
from autoavd.models import Check


class _FakeDeviceAdbClient:
    """Duck-typed stand-in covering every AdbClient method device_setup.py calls
    directly (list_devices/emu_avd_name/wait_for_boot_completed_with_freeze_detection/
    install_apk/launch_app) - environment.bootstrap_environment itself is
    monkeypatched out in the prepare_apk_for_burp tests below, so this fake does
    not need to also impersonate its checks."""

    def __init__(
        self,
        serial: str | None,
        *,
        devices: list[tuple[str, str]] | None = None,
        avd_names: dict[str, str] | None = None,
        boot_error: Exception | None = None,
        raise_on: set[str] | None = None,
    ) -> None:
        self.serial = serial
        self._devices = devices if devices is not None else []
        self._avd_names = avd_names or {}
        self._boot_error = boot_error
        self._raise_on = raise_on or set()
        self.installed: list[Path] = []
        self.launched: list[str] = []
        self.boot_wait_calls: list[tuple[float, float]] = []

    def _maybe_raise(self, name: str) -> None:
        if name in self._raise_on:
            raise AdbCommandError(f"{name} failed")

    def list_devices(self) -> list[tuple[str, str]]:
        self._maybe_raise("list_devices")
        return self._devices

    def emu_avd_name(self) -> str:
        self._maybe_raise("emu_avd_name")
        assert self.serial is not None
        return self._avd_names[self.serial]

    def wait_for_boot_completed_with_freeze_detection(
        self, timeout_seconds: float, *, offline_freeze_seconds: float = 240.0, **_: object
    ) -> None:
        self.boot_wait_calls.append((timeout_seconds, offline_freeze_seconds))
        if self._boot_error is not None:
            raise self._boot_error

    def install_apk(self, apk_path: Path) -> str:
        self._maybe_raise("install_apk")
        self.installed.append(apk_path)
        return "Success"

    def launch_app(self, package: str) -> None:
        self._maybe_raise("launch_app")
        self.launched.append(package)


def _settings(tmp_path: Path, **overrides: object) -> Settings:
    return Settings(_env_file=None, **overrides)


# --- resolve_running_avd_serial -----------------------------------------------


def test_resolve_running_avd_serial_matches_by_console_name(tmp_path: Path) -> None:
    clients = {
        "emulator-5554": _FakeDeviceAdbClient(
            "emulator-5554",
            devices=[("emulator-5554", "device"), ("emulator-5556", "device")],
            avd_names={"emulator-5554": "Pixel_6"},
        ),
        "emulator-5556": _FakeDeviceAdbClient(
            "emulator-5556", avd_names={"emulator-5556": "Pixel_6_2"}
        ),
        None: _FakeDeviceAdbClient(
            None, devices=[("emulator-5554", "device"), ("emulator-5556", "device")]
        ),
    }

    def factory(serial: str | None) -> _FakeDeviceAdbClient:
        return clients[serial]

    assert resolve_running_avd_serial(factory, "Pixel_6_2") == "emulator-5556"


def test_resolve_running_avd_serial_returns_none_when_no_match(tmp_path: Path) -> None:
    clients = {
        "emulator-5554": _FakeDeviceAdbClient(
            "emulator-5554", avd_names={"emulator-5554": "Pixel_6"}
        ),
        None: _FakeDeviceAdbClient(None, devices=[("emulator-5554", "device")]),
    }

    def factory(serial: str | None) -> _FakeDeviceAdbClient:
        return clients[serial]

    assert resolve_running_avd_serial(factory, "Pixel_9") is None


def test_resolve_running_avd_serial_ignores_offline_devices(tmp_path: Path) -> None:
    def factory(serial: str | None) -> _FakeDeviceAdbClient:
        if serial is None:
            return _FakeDeviceAdbClient(None, devices=[("emulator-5554", "offline")])
        raise AssertionError("should never scope into an offline device")

    assert resolve_running_avd_serial(factory, "Pixel_6") is None


def test_resolve_running_avd_serial_returns_none_when_list_devices_fails(tmp_path: Path) -> None:
    def factory(serial: str | None) -> _FakeDeviceAdbClient:
        return _FakeDeviceAdbClient(None, raise_on={"list_devices"})

    assert resolve_running_avd_serial(factory, "Pixel_6") is None


# --- wait_for_new_emulator_serial ----------------------------------------------


def test_wait_for_new_emulator_serial_returns_first_unseen_emulator_serial() -> None:
    def factory(serial: str | None) -> _FakeDeviceAdbClient:
        return _FakeDeviceAdbClient(
            None, devices=[("emulator-5554", "device"), ("emulator-5556", "offline")]
        )

    result = wait_for_new_emulator_serial(
        factory, {"emulator-5554"}, timeout_seconds=1.0, poll_interval_seconds=0.001
    )

    assert result == "emulator-5556"


def test_wait_for_new_emulator_serial_raises_on_timeout() -> None:
    def factory(serial: str | None) -> _FakeDeviceAdbClient:
        return _FakeDeviceAdbClient(None, devices=[])

    with pytest.raises(AdbTimeoutError):
        wait_for_new_emulator_serial(
            factory, set(), timeout_seconds=0.01, poll_interval_seconds=0.005
        )


# --- ensure_avd_running ---------------------------------------------------------


def test_ensure_avd_running_reuses_already_running_avd(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    scoped = _FakeDeviceAdbClient("emulator-5554", avd_names={"emulator-5554": "Pixel_6"})
    bare = _FakeDeviceAdbClient(None, devices=[("emulator-5554", "device")])
    clients = {"emulator-5554": scoped, None: bare}
    steps: list[tuple[str, str, str]] = []

    def factory(serial: str | None) -> _FakeDeviceAdbClient:
        return clients[serial]

    serial = ensure_avd_running(settings, factory, "Pixel_6", on_step=lambda *a: steps.append(a))

    assert serial == "emulator-5554"
    assert scoped.boot_wait_calls == [
        (settings.emulator_boot_wait_timeout_seconds, settings.offline_freeze_seconds)
    ]
    assert ("avd_select", "pass", "'Pixel_6' is already running as emulator-5554.") in steps


def test_ensure_avd_running_starts_a_new_emulator_when_not_running(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)
    started: list[str] = []

    def fake_start(settings_arg: Settings, avd_name: str) -> None:
        started.append(avd_name)

    monkeypatch.setattr(device_setup_module, "start_emulator_background", fake_start)

    bare_before = _FakeDeviceAdbClient(None, devices=[])
    bare_after = _FakeDeviceAdbClient(None, devices=[("emulator-5554", "device")])
    scoped = _FakeDeviceAdbClient("emulator-5554")
    call_count = {"n": 0}

    def factory(serial: str | None) -> _FakeDeviceAdbClient:
        if serial is not None:
            return scoped
        call_count["n"] += 1
        # First two adb_factory(None) calls are resolve_running_avd_serial's own
        # listing and ensure_avd_running's "known serials" snapshot - both taken
        # before the emulator has started, so both must still see no device.
        # Only the polling loop inside wait_for_new_emulator_serial (3rd+ call)
        # should observe the new serial.
        return bare_before if call_count["n"] <= 2 else bare_after

    serial = ensure_avd_running(settings, factory, "Pixel_6")

    assert serial == "emulator-5554"
    assert started == ["Pixel_6"]
    assert scoped.boot_wait_calls


def test_ensure_avd_running_propagates_frozen_device_error(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    scoped = _FakeDeviceAdbClient(
        "emulator-5554",
        avd_names={"emulator-5554": "Pixel_6"},
        boot_error=DeviceFrozenError("frozen"),
    )
    bare = _FakeDeviceAdbClient(None, devices=[("emulator-5554", "device")])
    clients = {"emulator-5554": scoped, None: bare}

    def factory(serial: str | None) -> _FakeDeviceAdbClient:
        return clients[serial]

    with pytest.raises(DeviceFrozenError):
        ensure_avd_running(settings, factory, "Pixel_6")


def test_ensure_avd_running_propagates_start_emulator_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)

    def fake_start(settings_arg: Settings, avd_name: str) -> None:
        raise AutoAvdError("could not run emulator")

    monkeypatch.setattr(device_setup_module, "start_emulator_background", fake_start)

    def factory(serial: str | None) -> _FakeDeviceAdbClient:
        return _FakeDeviceAdbClient(None, devices=[])

    with pytest.raises(AutoAvdError):
        ensure_avd_running(settings, factory, "Pixel_6")


# --- install_and_launch_apk ------------------------------------------------------


def test_install_and_launch_apk_installs_then_launches(tmp_path: Path) -> None:
    adb = _FakeDeviceAdbClient("emulator-5554")
    apk_path = tmp_path / "sample.apk"
    apk_path.write_bytes(b"fake")

    install_and_launch_apk(adb, apk_path, "com.example.bank")

    assert adb.installed == [apk_path]
    assert adb.launched == ["com.example.bank"]


def test_install_and_launch_apk_does_not_launch_when_install_fails(tmp_path: Path) -> None:
    adb = _FakeDeviceAdbClient("emulator-5554", raise_on={"install_apk"})
    apk_path = tmp_path / "sample.apk"
    apk_path.write_bytes(b"fake")

    with pytest.raises(AdbCommandError):
        install_and_launch_apk(adb, apk_path, "com.example.bank")

    assert adb.launched == []


# --- prepare_apk_for_burp (end-to-end orchestration) -----------------------------


def _fake_healthy_env_report() -> object:
    from autoavd.models import CheckReport

    return CheckReport(
        healthy=True, checks=[Check(name="device_proxy", status="pass", message="ok")]
    )


def _fake_unhealthy_env_report() -> object:
    from autoavd.models import CheckReport

    return CheckReport(
        healthy=False, checks=[Check(name="remount", status="fail", message="remount failed")]
    )


def test_prepare_apk_for_burp_full_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)
    scoped = _FakeDeviceAdbClient("emulator-5554", avd_names={"emulator-5554": "Pixel_6"})
    bare = _FakeDeviceAdbClient(None, devices=[("emulator-5554", "device")])
    clients = {"emulator-5554": scoped, None: bare}

    monkeypatch.setattr(
        device_setup_module,
        "bootstrap_environment",
        lambda settings_arg, adb: _fake_healthy_env_report(),
    )

    apk_path = tmp_path / "sample.apk"
    apk_path.write_bytes(b"fake")

    report = prepare_apk_for_burp(
        settings,
        lambda serial: clients[serial],
        avd_name="Pixel_6",
        apk_path=apk_path,
        package_name="com.example.bank",
    )

    assert isinstance(report, PrepareApkReport)
    assert report.healthy is True
    assert report.device_serial == "emulator-5554"
    assert scoped.installed == [apk_path]
    assert scoped.launched == ["com.example.bank"]
    assert any(c.name == "apk_ready" and c.status == "pass" for c in report.checks)


def test_prepare_apk_for_burp_stops_before_install_when_environment_unhealthy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)
    scoped = _FakeDeviceAdbClient("emulator-5554", avd_names={"emulator-5554": "Pixel_6"})
    bare = _FakeDeviceAdbClient(None, devices=[("emulator-5554", "device")])
    clients = {"emulator-5554": scoped, None: bare}

    monkeypatch.setattr(
        device_setup_module,
        "bootstrap_environment",
        lambda settings_arg, adb: _fake_unhealthy_env_report(),
    )

    report = prepare_apk_for_burp(
        settings,
        lambda serial: clients[serial],
        avd_name="Pixel_6",
        apk_path=tmp_path / "sample.apk",
        package_name="com.example.bank",
    )

    assert report.healthy is False
    assert scoped.installed == []
    assert scoped.launched == []


def test_prepare_apk_for_burp_reports_avd_failure_without_touching_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)
    env_calls: list[str] = []
    monkeypatch.setattr(
        device_setup_module,
        "bootstrap_environment",
        lambda settings_arg, adb: env_calls.append("called") or _fake_healthy_env_report(),
    )

    def factory(serial: str | None) -> _FakeDeviceAdbClient:
        return _FakeDeviceAdbClient(None, devices=[], raise_on={"list_devices"})

    def fake_start(settings_arg: Settings, avd_name: str) -> None:
        raise AutoAvdError("emulator binary not found")

    monkeypatch.setattr(device_setup_module, "start_emulator_background", fake_start)

    report = prepare_apk_for_burp(
        settings,
        factory,
        avd_name="Pixel_6",
        apk_path=tmp_path / "sample.apk",
        package_name="com.example.bank",
    )

    assert report.healthy is False
    assert report.device_serial is None
    assert any(c.name == "avd_ready" and c.status == "fail" for c in report.checks)
    assert env_calls == []


def test_prepare_apk_for_burp_reports_apk_install_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)
    scoped = _FakeDeviceAdbClient(
        "emulator-5554",
        avd_names={"emulator-5554": "Pixel_6"},
        raise_on={"install_apk"},
    )
    bare = _FakeDeviceAdbClient(None, devices=[("emulator-5554", "device")])
    clients = {"emulator-5554": scoped, None: bare}

    monkeypatch.setattr(
        device_setup_module,
        "bootstrap_environment",
        lambda settings_arg, adb: _fake_healthy_env_report(),
    )

    report = prepare_apk_for_burp(
        settings,
        lambda serial: clients[serial],
        avd_name="Pixel_6",
        apk_path=tmp_path / "sample.apk",
        package_name="com.example.bank",
    )

    assert report.healthy is False
    assert any(c.name == "apk_ready" and c.status == "fail" for c in report.checks)
    assert scoped.launched == []
