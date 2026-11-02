import os
import shutil
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

from autoavd.errors import AdbTimeoutError

T = TypeVar("T")


def run_with_timeout(fn: Callable[[], T], *, timeout: float) -> T:
    """Run fn() in a worker thread and enforce a wall-clock timeout around it -
    subprocess.run's own timeout only bounds one adb invocation, not a whole
    multi-step operation like wait_for_boot_completed's polling loop."""
    result: list[T] = []
    error: list[BaseException] = []

    def _target() -> None:
        try:
            result.append(fn())
        except BaseException as exc:  # noqa: BLE001 - re-raised in the caller's thread
            error.append(exc)

    worker = threading.Thread(target=_target, daemon=True)
    worker.start()
    worker.join(timeout=timeout)

    if worker.is_alive():
        # The thread cannot be killed; abandon it as a daemon so the interpreter
        # can still exit promptly instead of waiting for it to finish naturally.
        # Raised as AdbTimeoutError (not the AutoAvdError base class) so every
        # `except (AdbCommandError, AdbTimeoutError)` around an AdbClient call
        # actually catches this instead of the exception reaching the CLI
        # unhandled - this is the only caller of run_with_timeout.
        raise AdbTimeoutError(f"operation did not complete within {timeout} seconds")
    if error:
        raise error[0]
    return result[0]


def _sdk_roots() -> list[Path]:
    roots = [os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT")]
    if sys.platform == "win32":
        roots.append(os.path.expandvars(r"%LOCALAPPDATA%\Android\Sdk"))
    elif sys.platform == "darwin":
        roots.append(os.path.expanduser("~/Library/Android/sdk"))
    else:
        roots.append(os.path.expanduser("~/Android/Sdk"))
    return [Path(root) for root in roots if root]


def resolve_sdk_binary(configured: str, sdk_subdir: str) -> str:
    """Expand %VAR%/$VAR/~ in a configured binary, and - when it is still a bare
    name (the "adb"/"emulator" defaults) that isn't on PATH - fall back to the
    standard Android SDK locations, so a fresh checkout works on Windows and
    Linux alike without a .env pointing at the SDK."""
    expanded = os.path.expanduser(os.path.expandvars(configured))
    if os.sep in expanded or (os.altsep and os.altsep in expanded):
        return expanded
    if shutil.which(expanded):
        return expanded
    exe = expanded + (".exe" if sys.platform == "win32" and not expanded.endswith(".exe") else "")
    for root in _sdk_roots():
        candidate = root / sdk_subdir / exe
        if candidate.is_file():
            return str(candidate)
    return expanded
