from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Every field is overridable via an environment variable of the same
    uppercased name (e.g. ADB_BINARY), or via a `.env` file in the working
    directory - both ADB_BINARY and EMULATOR_BINARY additionally support
    %VAR%/$VAR expansion (see adb.py/emulator.py), which is what makes a
    Windows SDK path like %LOCALAPPDATA%\\Android\\Sdk\\platform-tools\\adb.exe
    work without hardcoding a username into a committed path.
    """

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    audit_log_path: Path | None = None

    adb_binary: str = "adb"
    adb_command_timeout_seconds: int = Field(default=30, gt=0)
    adb_install_timeout_seconds: int = Field(default=180, gt=0)
    reboot_wait_timeout_seconds: float = Field(default=120.0, gt=0.0)
    offline_freeze_seconds: float = Field(default=240.0, gt=0.0)
    """How long a device may sit 'offline' (or vanish entirely) from `adb
    devices` while waiting for it to boot before the wait is treated as a
    frozen device rather than a slow one. ARM64-translated system images
    (needed for apps with arm-only native libraries) boot much slower than a
    native x86_64 image and can genuinely hang after a reboot; without this
    ceiling a caller would otherwise block for the full boot-wait timeout with
    no diagnostic signal."""

    emulator_binary: str = "emulator"
    emulator_extra_args: str = "-no-snapshot-load -writable-system"
    """`-writable-system` is not optional - a plain `adb root && adb remount`
    reliably fails with an avb_ops_user.cpp error without it.
    `-no-snapshot-load` avoids resuming into a stale snapshot state."""
    emulator_boot_wait_timeout_seconds: float = Field(default=120.0, gt=0.0)
    emulator_log_path: Path = Path(".autoavd/emulator.log")
    emulator_pid_file: Path = Path(".autoavd/emulator.pid")
    device_internet_check_host: str = "8.8.8.8"

    proxy_host_port: str = "10.0.2.2:8080"
    """Burp's (or any other intercepting proxy's) listen address as seen from
    inside the emulator - 10.0.2.2 is the emulator's alias for the host
    machine's loopback interface."""
    ca_cert_path: Path | None = None
    """Path to the proxy's CA certificate (PEM or DER - e.g. exported from
    Burp's Proxy > Options > Import/Export CA certificate). Installed into the
    device's system trust store; without it, HTTPS traffic will fail with
    certificate errors until it's trusted some other way."""

    ca_install_method: Literal["remount", "tmpfs"] = "remount"
    """How the CA certificate reaches the system trust store. "remount" disables
    dm-verity, remounts /system read-write and reboots so the cert is
    persistent. "tmpfs" only needs root: it mounts a tmpfs over
    /system/etc/security/cacerts holding the existing certs plus this one - no
    verity change, no remount, no reboot, but it is gone after the next boot
    (re-running prepare-apk puts it back). Use "tmpfs" when disable-verity
    leaves the AVD boot-looping on "vbmeta digest mismatch", as recent
    emulator builds do with API 30 images. Works up to API 33; API 34+ reads
    CAs from the conscrypt APEX instead."""

    apk_library_dir: Path = Path(".autoavd/apks")
    apk_library_max_entries: int = Field(default=200, gt=0)

    frida_bypass_script: Path = Path(".autoavd/frida/bypass.js")
    """JS script loaded into the target app when prepare-apk is run with
    --frida-bypass (root/emulator-detection + TLS-trust + SSL-pinning
    neutralisation). Override per-run with --frida-script."""

    frida_server_local_path: Path = Path(".autoavd/frida/fs16")
    """Host-side path to the frida-server binary pushed to the device. It must
    match the device ABI (e.g. x86_64 for a standard emulator) and the host
    `frida` Python package version. Override with --frida-server."""

    frida_server_device_path: str = "/data/local/tmp/frida16"
    """Where the frida-server binary is placed and run on the device."""
