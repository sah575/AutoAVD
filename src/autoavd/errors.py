class AutoAvdError(RuntimeError):
    """Base class for actionable AutoAVD runtime errors."""


class ApkValidationError(AutoAvdError):
    pass


class AdbCommandError(AutoAvdError):
    pass


class AdbTimeoutError(AutoAvdError):
    pass


class DeviceFrozenError(AutoAvdError):
    """Raised when a device stays 'offline' (or vanishes from `adb devices`)
    for longer than a reasonable ceiling while waiting for it to boot - a
    genuinely stuck emulator, as opposed to one that is merely slow. Distinct
    from AdbTimeoutError so callers can tell the two apart and give the tester
    an actionable "cold-boot it" message instead of "keep waiting"."""
