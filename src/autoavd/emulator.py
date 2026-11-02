import contextlib
import os
import shlex
import signal
import subprocess  # nosec B404 - starting the Android emulator is the point here

from autoavd.config import Settings
from autoavd.errors import AutoAvdError
from autoavd.util import resolve_sdk_binary


def _resolved_binary(settings: Settings) -> str:
    """.env files are read as plain KEY=VALUE strings - they are never passed
    through a shell, so a Windows-style ``%LOCALAPPDATA%`` reference in
    ``EMULATOR_BINARY`` (the natural way to write a per-user SDK path without
    hardcoding a username) would otherwise reach ``subprocess`` completely
    unexpanded. ``os.path.expandvars`` resolves that same ``%VAR%`` syntax on
    Windows (and ``$VAR``/``${VAR}`` on POSIX) - note this is cmd.exe-style, not
    PowerShell's ``$env:VAR``, which only exists inside a live PowerShell
    session.
    """
    return resolve_sdk_binary(settings.emulator_binary, "emulator")


def _resolved_extra_args(settings: Settings) -> list[str]:
    return shlex.split(os.path.expandvars(settings.emulator_extra_args))


def list_avds(settings: Settings, *, timeout_seconds: float = 15.0) -> list[str]:
    binary = _resolved_binary(settings)
    try:
        result = subprocess.run(  # nosec B603
            [binary, "-list-avds"],
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
        )
    except OSError as exc:
        raise AutoAvdError(f"could not run '{binary} -list-avds': {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise AutoAvdError(f"'{binary} -list-avds' timed out") from exc
    if result.returncode != 0:
        stderr = result.stderr.decode("utf-8", errors="replace")
        raise AutoAvdError(f"'{binary} -list-avds' failed: {stderr}")
    stdout = result.stdout.decode("utf-8", errors="replace")
    return [line.strip() for line in stdout.splitlines() if line.strip()]


def start_emulator_background(settings: Settings, avd_name: str) -> subprocess.Popen[bytes]:
    """Start the emulator detached in the background, logging to
    ``settings.emulator_log_path`` and recording its PID to
    ``settings.emulator_pid_file``, so ``stop_tracked_emulator`` can later
    recognize and stop only an instance this tool itself started.
    """
    binary = _resolved_binary(settings)
    command = [binary, "-avd", avd_name, *_resolved_extra_args(settings)]
    settings.emulator_log_path.parent.mkdir(parents=True, exist_ok=True)
    log_handle = settings.emulator_log_path.open("ab")
    try:
        process = subprocess.Popen(  # nosec B603
            command,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except OSError as exc:
        raise AutoAvdError(f"could not run '{binary}': {exc}") from exc
    settings.emulator_pid_file.parent.mkdir(parents=True, exist_ok=True)
    settings.emulator_pid_file.write_text(str(process.pid), encoding="utf-8")
    return process


def stop_tracked_emulator(settings: Settings) -> bool:
    """Stop an emulator *this tool itself started* (tracked via
    ``emulator_pid_file``). Never touches an emulator it has no recorded PID
    for - an instance started by hand (or by Android Studio) might be
    mid-test, so recovery only ever cleans up its own leftovers.
    """
    pid_file = settings.emulator_pid_file
    if not pid_file.is_file():
        return False
    try:
        pid = int(pid_file.read_text(encoding="utf-8").strip())
    except ValueError:
        pid_file.unlink(missing_ok=True)
        return False
    with contextlib.suppress(OSError):  # already gone - still clear the stale PID file below
        os.kill(pid, signal.SIGTERM)
    pid_file.unlink(missing_ok=True)
    return True
