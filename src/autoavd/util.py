import threading
from collections.abc import Callable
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
