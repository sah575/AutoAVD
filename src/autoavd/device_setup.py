"""Orchestration for turning "an AVD name + a library APK" into a proxy-ready,
traffic-capturing device in one call: resolve or boot the AVD, wait for a
*real* boot (not just adb transport) with frozen-device detection, bootstrap
root/verity/remount/proxy/CA via ``environment.py``, then install and launch
the APK.

Every function here takes plain settings/callables and returns plain data, so
it is usable from the CLI or a test with no framework/UI state involved. Each
step reports through an ``on_step`` callback so a caller gets clear
step-by-step status instead of one opaque success/failure at the end - see
cli.py's ``prepare-apk`` command for how that is rendered.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from autoavd.adb import AdbClient
from autoavd.config import Settings
from autoavd.emulator import start_emulator_background
from autoavd.environment import bootstrap_environment
from autoavd.errors import AdbCommandError, AdbTimeoutError, AutoAvdError, DeviceFrozenError
from autoavd.models import Check

StepStatus = Literal["running", "pass", "warn", "fail"]
OnStep = Callable[[str, StepStatus, str], None]
AdbFactory = Callable[[str | None], AdbClient]


def _noop_on_step(step: str, status: StepStatus, message: str) -> None:
    return None


class PrepareApkReport(BaseModel):
    healthy: bool
    device_serial: str | None = None
    checks: list[Check] = Field(default_factory=list)


def resolve_running_avd_serial(adb_factory: AdbFactory, avd_name: str) -> str | None:
    """Return the serial of an already-booted emulator running ``avd_name``, or
    None if no currently-online device matches. Matches via ``adb emu avd
    name`` (a real running instance's own answer), not a serial-number
    heuristic - with more than one emulator running, serial order alone can't
    tell them apart, and picking the wrong one would silently bootstrap/install
    onto the wrong device.
    """
    bare = adb_factory(None)
    try:
        devices = bare.list_devices()
    except (AdbCommandError, AdbTimeoutError):
        return None
    for serial, state in devices:
        if state != "device":
            continue
        try:
            name = adb_factory(serial).emu_avd_name()
        except (AdbCommandError, AdbTimeoutError):
            continue
        if name == avd_name:
            return serial
    return None


def wait_for_new_emulator_serial(
    adb_factory: AdbFactory,
    known_serials: set[str],
    *,
    timeout_seconds: float,
    poll_interval_seconds: float = 2.0,
) -> str:
    """Poll ``adb devices`` until a serial that wasn't already present shows up
    (in any state - offline is fine here, boot completion is checked
    separately). Needed because ``emulator -avd ...`` returns immediately while
    the emulator process itself starts in the background.
    """
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            devices = adb_factory(None).list_devices()
        except (AdbCommandError, AdbTimeoutError):
            devices = []
        for serial, _state in devices:
            if serial not in known_serials and serial.startswith("emulator-"):
                return serial
        time.sleep(poll_interval_seconds)
    raise AdbTimeoutError(
        f"No new emulator serial appeared within {timeout_seconds}s after starting the AVD."
    )


def ensure_avd_running(
    settings: Settings,
    adb_factory: AdbFactory,
    avd_name: str,
    *,
    on_step: OnStep = _noop_on_step,
) -> str:
    """Reuse an already-running instance of ``avd_name`` if one is online;
    otherwise start it and wait for both an adb serial to appear and a real
    ``sys.boot_completed=1``, raising ``DeviceFrozenError`` instead of hanging
    forever if the device gets stuck 'offline' past a reasonable ceiling.
    Returns the device's serial.
    """
    on_step("avd_select", "running", f"Checking whether '{avd_name}' is already running...")
    serial = resolve_running_avd_serial(adb_factory, avd_name)
    if serial is not None:
        on_step("avd_select", "pass", f"'{avd_name}' is already running as {serial}.")
    else:
        bare = adb_factory(None)
        try:
            known = {s for s, _ in bare.list_devices()}
        except (AdbCommandError, AdbTimeoutError):
            known = set()

        on_step("avd_start", "running", f"Starting emulator for AVD '{avd_name}'...")
        try:
            start_emulator_background(settings, avd_name)
        except AutoAvdError as exc:
            on_step("avd_start", "fail", f"Could not start the emulator: {exc}")
            raise

        try:
            serial = wait_for_new_emulator_serial(
                adb_factory,
                known,
                timeout_seconds=settings.emulator_boot_wait_timeout_seconds,
            )
        except AdbTimeoutError as exc:
            on_step("avd_start", "fail", str(exc))
            raise
        on_step("avd_start", "pass", f"Emulator serial {serial} appeared.")

    on_step(
        "avd_boot",
        "running",
        f"Waiting for {serial} to finish booting "
        f"(up to {settings.emulator_boot_wait_timeout_seconds:.0f}s, "
        f"treated as frozen after {settings.offline_freeze_seconds:.0f}s offline)...",
    )
    try:
        adb_factory(serial).wait_for_boot_completed_with_freeze_detection(
            settings.emulator_boot_wait_timeout_seconds,
            offline_freeze_seconds=settings.offline_freeze_seconds,
        )
    except (DeviceFrozenError, AdbTimeoutError) as exc:
        on_step("avd_boot", "fail", str(exc))
        raise
    on_step("avd_boot", "pass", f"{serial} finished booting.")
    return serial


def install_and_launch_apk(
    adb: AdbClient,
    apk_path: Path,
    package_name: str,
    *,
    on_step: OnStep = _noop_on_step,
) -> None:
    on_step("apk_install", "running", f"Installing {apk_path.name}...")
    try:
        output = adb.install_apk(apk_path)
    except (AdbCommandError, AdbTimeoutError) as exc:
        on_step("apk_install", "fail", f"Install failed: {exc}")
        raise
    on_step("apk_install", "pass", output or "Installed.")

    on_step("apk_launch", "running", f"Launching {package_name}...")
    try:
        adb.launch_app(package_name)
    except (AdbCommandError, AdbTimeoutError) as exc:
        on_step("apk_launch", "fail", f"Launch failed: {exc}")
        raise
    on_step("apk_launch", "pass", f"Launched {package_name}.")


def prepare_apk_for_burp(
    settings: Settings,
    adb_factory: AdbFactory,
    *,
    avd_name: str,
    apk_path: Path,
    package_name: str,
    on_step: OnStep = _noop_on_step,
) -> PrepareApkReport:
    """The full one-command flow: resolve/boot the AVD, wait for a real boot
    with freeze detection, bootstrap the proxy environment (root/verity/
    remount/proxy/CA - via ``environment.bootstrap_environment``), then install
    and launch the APK. Stops at the first failing stage rather than
    attempting later steps against a device that isn't ready, and always
    returns a report instead of raising - failures are reported as a failing
    check.
    """
    try:
        serial = ensure_avd_running(settings, adb_factory, avd_name, on_step=on_step)
    except AutoAvdError as exc:
        return PrepareApkReport(
            healthy=False,
            device_serial=None,
            checks=[Check(name="avd_ready", status="fail", message=str(exc))],
        )

    adb = adb_factory(serial)

    on_step("environment", "running", "Bootstrapping root/verity/remount/proxy/CA...")
    env_report = bootstrap_environment(settings, adb)
    for check in env_report.checks:
        on_step(f"env.{check.name}", check.status, check.message)

    if not env_report.healthy:
        on_step(
            "environment",
            "fail",
            "One or more environment checks failed - fix them before continuing.",
        )
        return PrepareApkReport(healthy=False, device_serial=serial, checks=env_report.checks)
    on_step("environment", "pass", "Device is rooted, remounted, and pointed at the proxy.")

    checks = list(env_report.checks)
    try:
        install_and_launch_apk(adb, apk_path, package_name, on_step=on_step)
    except (AdbCommandError, AdbTimeoutError) as exc:
        checks.append(Check(name="apk_ready", status="fail", message=str(exc)))
        return PrepareApkReport(healthy=False, device_serial=serial, checks=checks)

    checks.append(
        Check(
            name="apk_ready",
            status="pass",
            message=f"{package_name} installed and launched on {serial}.",
        )
    )
    return PrepareApkReport(healthy=True, device_serial=serial, checks=checks)
