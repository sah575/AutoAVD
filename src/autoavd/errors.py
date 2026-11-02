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


class FridaBypassError(AutoAvdError):
    """Raised when the optional --frida-bypass step can't start: the `frida`
    Python package isn't installed, the frida-server binary is missing, the
    bypass script can't be read, or frida-server won't come up on the device."""
