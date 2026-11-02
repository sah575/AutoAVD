import subprocess  # nosec B404 - invoking the adb binary is the entire point of this module
import time
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

from autoavd.audit import emit_audit_event
from autoavd.config import Settings
from autoavd.errors import AdbCommandError, AdbTimeoutError, DeviceFrozenError
from autoavd.util import resolve_sdk_binary, run_with_timeout

T = TypeVar("T")


class AdbClient:
    """Thin subprocess wrapper around ``adb`` - the only place adb is invoked.
    Deliberately scoped to what the ``prepare-apk`` flow needs (root/verity/
    remount/proxy, install/launch, device+boot discovery) rather than a full
    UI-automation surface.
    """

    def __init__(self, settings: Settings, *, device_serial: str | None = None) -> None:
        self._settings = settings
        self._device_serial = device_serial

    @property
    def device_serial(self) -> str | None:
        return self._device_serial

    def launch_app(self, package: str) -> None:
        self._run_audited(
            "adb.launch_app",
            {"package": package},
            lambda: self._run(
                ["shell", "monkey", "-p", package, "-c", "android.intent.category.LAUNCHER", "1"]
            ),
        )

    def install_apk(self, apk_path: Path) -> str:
        """``adb install -r`` - the ``-r`` allows reinstalling over an existing
        test build (the common case here) instead of failing with
        INSTALL_FAILED_ALREADY_EXISTS."""

        def _install() -> str:
            result = self._run(
                ["install", "-r", str(apk_path)],
                timeout=self._settings.adb_install_timeout_seconds,
            )
            return _combined_output(result)

        return self._run_audited(
            "adb.install_apk",
            {"apk_path": str(apk_path)},
            _install,
            timeout=self._settings.adb_install_timeout_seconds,
        )

    def push_file(self, local: Path, remote: str) -> None:
        self._run_audited(
            "adb.push_file",
            {"local": str(local), "remote": remote},
            lambda: self._run(["push", str(local), remote]),
        )

    def copy_file(self, src: str, dst: str) -> None:
        self._run_audited(
            "adb.copy_file",
            {"src": src, "dst": dst},
            lambda: self._run(["shell", "cp", src, dst]),
        )

    def chmod(self, path: str, mode: str) -> None:
        self._run_audited(
            "adb.chmod",
            {"path": path, "mode": mode},
            lambda: self._run(["shell", "chmod", mode, path]),
        )

    def restorecon(self, path: str) -> None:
        """Relabel path's SELinux context to match its parent directory's
        default (e.g. ``system_file`` for /system/etc/security/cacerts). A
        file copied in via ``cp`` can otherwise keep the context of its source
        location (e.g. /sdcard's) instead of picking up the destination
        directory's - under SELinux enforcing mode that mismatch makes Android
        silently refuse to trust a CA cert file even though it's present with
        correct ownership and permissions."""
        self._run_audited(
            "adb.restorecon",
            {"path": path},
            lambda: self._run(["shell", "restorecon", "-v", path]),
        )

    def shell_script(self, script: str) -> str:
        """Run ``script`` through the device's ``sh -c`` in a single adb call -
        for multi-step sequences (e.g. the tmpfs CA mount) whose state must not
        be observed half-applied between separate adb invocations."""

        def _run_script() -> str:
            result = self._run(["shell", script])
            return _combined_output(result)

        return self._run_audited("adb.shell_script", {"script": script}, _run_script)

    def adb_version(self) -> str:
        def _get() -> str:
            result = self._run(["version"])
            return result.stdout.decode("utf-8", errors="replace").splitlines()[0]

        return self._run_audited("adb.adb_version", {}, _get)

    def list_devices(self) -> list[tuple[str, str]]:
        """Return (serial, state) pairs, e.g. [("emulator-5554", "device")]."""

        def _list() -> list[tuple[str, str]]:
            result = self._run(["devices"])
            text = result.stdout.decode("utf-8", errors="replace")
            devices = []
            for line in text.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 2:
                    devices.append((parts[0], parts[1]))
            return devices

        return self._run_audited("adb.list_devices", {}, _list)

    def root(self) -> str:
        def _root() -> str:
            result = self._run(["root"])
            return _combined_output(result)

        return self._run_audited("adb.root", {}, _root)

    def disable_verity(self) -> str:
        def _disable() -> str:
            result = self._run(["disable-verity"])
            return _combined_output(result)

        return self._run_audited("adb.disable_verity", {}, _disable)

    def remount(self) -> str:
        def _remount() -> str:
            result = self._run(["remount"])
            return _combined_output(result)

        return self._run_audited("adb.remount", {}, _remount)

    def reboot(self) -> None:
        self._run_audited("adb.reboot", {}, lambda: self._run(["reboot"]))

    def wait_for_device(self, timeout_seconds: float) -> None:
        self._run_audited(
            "adb.wait_for_device",
            {"timeout_seconds": timeout_seconds},
            lambda: self._run(["wait-for-device"], timeout=timeout_seconds),
            timeout=timeout_seconds,
        )

    def wait_for_boot_completed(
        self, timeout_seconds: float, *, poll_interval_seconds: float = 2.0
    ) -> None:
        """Poll ``getprop sys.boot_completed`` until it reports ``1``.
        ``wait_for_device`` only proves the adb transport is up, which happens
        well before system_server, the ``/sdcard`` FUSE mount, or networking are
        ready - on a slow-booting image (e.g. an ARM64-translated system image,
        needed for apps with arm-only native libraries) that gap is large enough
        that a step run right after a reboot (setting the proxy, pushing the CA
        cert) fails against a device that isn't actually ready yet.
        """

        def _wait() -> None:
            deadline = time.monotonic() + timeout_seconds
            while time.monotonic() < deadline:
                try:
                    result = self._run(["shell", "getprop", "sys.boot_completed"])
                    if result.stdout.decode("utf-8", errors="replace").strip() == "1":
                        return
                except AdbCommandError:
                    pass
                time.sleep(poll_interval_seconds)
            raise AdbTimeoutError(
                f"device did not report sys.boot_completed=1 within {timeout_seconds}s"
            )

        self._run_audited(
            "adb.wait_for_boot_completed",
            {"timeout_seconds": timeout_seconds},
            _wait,
            timeout=timeout_seconds + 10.0,
        )

    def wait_for_boot_completed_with_freeze_detection(
        self,
        timeout_seconds: float,
        *,
        offline_freeze_seconds: float = 240.0,
        poll_interval_seconds: float = 2.0,
    ) -> None:
        """Like ``wait_for_boot_completed``, but also watches this device's own
        line in ``adb devices`` while waiting. ``wait_for_device`` only proves
        the adb transport connected once - it says nothing about a device that
        goes (or stays) 'offline' afterward, which is exactly what a stuck/
        frozen ARM64-translated boot looks like. If this device's serial is
        missing or reports 'offline' for longer than ``offline_freeze_seconds``,
        raises ``DeviceFrozenError`` with an actionable message instead of
        silently waiting out the full timeout.

        Requires ``device_serial`` to have been set on this client - unlike most
        other methods here, this one has to know which line of ``adb devices``
        is "its own".
        """
        if self._device_serial is None:
            raise AdbCommandError(
                "wait_for_boot_completed_with_freeze_detection requires a device_serial"
            )
        serial = self._device_serial

        def _wait() -> None:
            deadline = time.monotonic() + timeout_seconds
            offline_since: float | None = None
            while time.monotonic() < deadline:
                try:
                    devices = dict(self.list_devices())
                except (AdbCommandError, AdbTimeoutError):
                    devices = {}
                state = devices.get(serial)
                if state == "device":
                    offline_since = None
                    try:
                        result = self._run(["shell", "getprop", "sys.boot_completed"])
                        if result.stdout.decode("utf-8", errors="replace").strip() == "1":
                            return
                    except AdbCommandError:
                        pass
                else:
                    if offline_since is None:
                        offline_since = time.monotonic()
                    elif time.monotonic() - offline_since > offline_freeze_seconds:
                        raise DeviceFrozenError(
                            f"{serial} has been "
                            f"{state or 'missing from `adb devices`'} for over "
                            f"{offline_freeze_seconds:.0f}s while waiting to boot - it "
                            "may be frozen. Stop it and cold-boot instead (drop "
                            "-no-snapshot-load, or wipe the AVD's data) rather than "
                            "continuing to wait."
                        )
                time.sleep(poll_interval_seconds)
            raise AdbTimeoutError(
                f"device did not report sys.boot_completed=1 within {timeout_seconds}s"
            )

        self._run_audited(
            "adb.wait_for_boot_completed_with_freeze_detection",
            {
                "timeout_seconds": timeout_seconds,
                "offline_freeze_seconds": offline_freeze_seconds,
            },
            _wait,
            timeout=timeout_seconds + 10.0,
        )

    def emu_avd_name(self) -> str:
        """Ask the emulator console (via ``adb emu``, no telnet auth needed)
        which AVD this device's serial is actually running - used to match a
        selected AVD name against an already-running instance instead of
        guessing from serial numbers, which can't distinguish AVDs when more
        than one is up.
        """

        def _get() -> str:
            result = self._run(["emu", "avd", "name"])
            lines = [
                line.strip()
                for line in result.stdout.decode("utf-8", errors="replace").splitlines()
                if line.strip() and line.strip().upper() != "OK"
            ]
            if not lines:
                raise AdbCommandError("'adb emu avd name' returned no output")
            return lines[0]

        return self._run_audited("adb.emu_avd_name", {}, _get)

    def shell_id(self) -> str:
        def _get() -> str:
            result = self._run(["shell", "id"])
            return result.stdout.decode("utf-8", errors="replace").strip()

        return self._run_audited("adb.shell_id", {}, _get)

    def get_global_setting(self, key: str) -> str:
        def _get() -> str:
            result = self._run(["shell", "settings", "get", "global", key])
            return result.stdout.decode("utf-8", errors="replace").strip()

        return self._run_audited("adb.get_global_setting", {"key": key}, _get)

    def set_global_setting(self, key: str, value: str) -> None:
        self._run_audited(
            "adb.set_global_setting",
            {"key": key, "value": value},
            lambda: self._run(["shell", "settings", "put", "global", key, value]),
        )

    def file_exists(self, remote_path: str) -> bool:
        """Cheap existence check via ``adb shell test -e`` - used to skip
        reinstalling a file (e.g. the CA cert) that's already in place instead
        of unconditionally pushing/copying/chmod'ing it, and the reboot that
        would otherwise follow, on every single run."""

        def _check() -> bool:
            try:
                self._run(["shell", "test", "-e", remote_path])
                return True
            except AdbCommandError:
                return False

        return self._run_audited("adb.file_exists", {"remote_path": remote_path}, _check)

    def read_file(self, remote_path: str) -> bytes:
        """Return remote_path's raw bytes via ``adb exec-out cat`` - binary-safe,
        unlike ``adb shell cat`` which can mangle bytes through the shell
        protocol. Used to compare an already-installed file's content against
        what would otherwise be reinstalled."""

        def _read() -> bytes:
            result = self._run(["exec-out", "cat", remote_path])
            return result.stdout

        return self._run_audited("adb.read_file", {"remote_path": remote_path}, _read)

    def ping(self, host: str, *, count: int = 1) -> str:
        """Raw ICMP reachability from the device's own network namespace -
        unlike checking the configured proxy value, this actually proves the
        device can reach the outside world at all, independent of whether an
        HTTP proxy is pointed at a service that happens to be listening."""

        def _ping() -> str:
            result = self._run(["shell", "ping", "-c", str(count), "-W", "2", host])
            return _combined_output(result)

        return self._run_audited("adb.ping", {"host": host, "count": count}, _ping)

    def _run_audited(
        self,
        action: str,
        extra: dict[str, object],
        fn: Callable[[], T],
        *,
        timeout: float | None = None,
    ) -> T:
        started = time.monotonic()
        effective_timeout = (
            timeout if timeout is not None else self._settings.adb_command_timeout_seconds
        )
        try:
            result = run_with_timeout(fn, timeout=effective_timeout)
        except Exception as exc:
            self._audit(action, extra, result="error", error=str(exc), started=started)
            raise
        self._audit(action, extra, result="ok", error=None, started=started)
        return result

    def _audit(
        self,
        action: str,
        extra: dict[str, object],
        *,
        result: str,
        error: str | None,
        started: float,
    ) -> None:
        event: dict[str, object] = {
            "action": action,
            **extra,
            "result": result,
            "duration_ms": int((time.monotonic() - started) * 1000),
        }
        if error is not None:
            event["error"] = error
        emit_audit_event(self._settings.audit_log_path, event)

    def _run(
        self, args: list[str], *, timeout: float | None = None
    ) -> subprocess.CompletedProcess[bytes]:
        # .env files are read as plain KEY=VALUE strings, never through a shell,
        # so a Windows-style ADB_BINARY=%LOCALAPPDATA%\...\adb.exe would
        # otherwise reach subprocess unexpanded.
        command = [resolve_sdk_binary(self._settings.adb_binary, "platform-tools")]
        if self._device_serial:
            command.extend(["-s", self._device_serial])
        command.extend(args)
        effective_timeout = (
            timeout if timeout is not None else self._settings.adb_command_timeout_seconds
        )
        try:
            # List args, shell=False; adb_binary itself comes from operator config, not
            # untrusted input.
            result = subprocess.run(  # nosec B603
                command,
                capture_output=True,
                timeout=effective_timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise AdbTimeoutError(f"adb command timed out: {' '.join(args)}") from exc
        except OSError as exc:
            # Most commonly FileNotFoundError - the configured adb_binary isn't
            # on PATH at all.
            raise AdbCommandError(
                f"could not run '{self._settings.adb_binary}': {exc}"
            ) from exc
        if result.returncode != 0:
            # Some adb-shelled-out commands (e.g. toolbox/busybox `ping` on
            # certain system images) write their actual failure reason to
            # stdout rather than stderr - showing only stderr here would
            # silently produce an empty, undiagnosable error message.
            output = _combined_output(result)
            raise AdbCommandError(
                f"adb command failed (exit {result.returncode}): {' '.join(args)}: {output}"
            )
        return result


def _combined_output(result: subprocess.CompletedProcess[bytes]) -> str:
    stdout = result.stdout.decode("utf-8", errors="replace")
    stderr = result.stderr.decode("utf-8", errors="replace")
    return (stdout + stderr).strip()
