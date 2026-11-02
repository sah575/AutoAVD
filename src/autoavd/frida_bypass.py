"""Optional Frida-driven bypass launcher for ``prepare-apk --frida-bypass``.

All frida-specific logic (and the optional ``frida`` dependency) lives here so
the rest of autoavd neither imports nor requires frida unless the bypass is
explicitly requested. It works identically on Windows and Linux: the
frida-server binary is an Android ELF pushed to the device over adb, and the
host talks to it through the ``frida`` Python bindings - no shell-specific
orchestration, no ``setsid``/``pkill``/``nohup`` divergence between OSes.

Because adbd on these pentest AVDs already runs as root (``adb root``), the
server is started with a plain ``adb shell`` rather than a nested ``su 0 sh
-c`` - which also avoids quoting differences between the host shells.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from threading import Event
from typing import Any

from autoavd.adb import AdbClient
from autoavd.errors import FridaBypassError

EventSink = Callable[[str], None]


def _basename(device_path: str) -> str:
    return device_path.rsplit("/", 1)[-1]


def _frida_running(adb: AdbClient, device_path: str) -> bool:
    name = _basename(device_path)
    # The pipeline's exit status is `wc`'s (always 0), so a no-match `grep`
    # doesn't raise AdbCommandError; we read the count off the last line.
    out = adb.shell_script(f"ps -A 2>/dev/null | grep {name} | grep -v grep | wc -l")
    for line in reversed(out.strip().splitlines()):
        token = line.strip()
        if token.isdigit():
            return int(token) > 0
    return False


def ensure_frida_server(
    adb: AdbClient,
    *,
    server_local: Path,
    device_path: str,
    on_event: EventSink = print,
    settle_seconds: float = 2.0,
) -> None:
    """Make sure a frida-server is running on the device. Idempotent.

    Pushes the binary if it isn't already on the device, makes it executable,
    sets SELinux permissive, and starts it (detached) as root. Raises
    FridaBypassError if the binary is missing locally or the server won't come
    up.
    """
    adb.root()
    if _frida_running(adb, device_path):
        on_event("[frida] frida-server zaten çalışıyor")
        return

    if not adb.file_exists(device_path):
        if not server_local.is_file():
            raise FridaBypassError(
                f"frida-server binary not found at '{server_local}'. Download the "
                "frida-server build matching the device ABI (e.g. x86_64) and the "
                "host 'frida' package version, then set --frida-server / "
                "FRIDA_SERVER_LOCAL_PATH."
            )
        on_event(f"[frida] frida-server cihaza gönderiliyor -> {device_path}")
        adb.push_file(server_local, device_path)

    adb.chmod(device_path, "755")
    adb.shell_script("setenforce 0")
    # nohup + full redirect so adb shell returns instead of holding the
    # connection open on the server's stdio.
    adb.shell_script(f"nohup {device_path} >/dev/null 2>&1 </dev/null &")
    time.sleep(settle_seconds)

    if not _frida_running(adb, device_path):
        raise FridaBypassError(
            "frida-server did not come up on the device after start. Check that "
            f"'{device_path}' matches the device ABI and is executable."
        )
    on_event("[frida] frida-server başlatıldı")


def run_bypass(
    *,
    package: str,
    script_path: Path,
    on_event: EventSink = print,
    device_timeout: float = 10.0,
    respawn_delay_seconds: float = 2.0,
) -> None:
    """Spawn ``package`` under frida with ``script_path`` loaded, keep it hooked,
    and auto-respawn if it exits. Blocks until interrupted (Ctrl+C).

    Spawning (not attaching) guarantees the hooks are in place before the app's
    root/pinning checks run. Requires the optional ``frida`` package.
    """
    try:
        import frida
    except ImportError as exc:  # pragma: no cover - exercised via install state
        raise FridaBypassError(
            "the 'frida' package is required for --frida-bypass. Install it with "
            "'pip install frida==16.7.19' (the version must match the frida-server "
            "binary pushed to the device), or 'pip install autoavd[frida]'."
        ) from exc

    if not script_path.is_file():
        raise FridaBypassError(f"frida bypass script not found: '{script_path}'")
    source = script_path.read_text(encoding="utf-8")

    device = frida.get_usb_device(timeout=device_timeout)
    gone = Event()

    def on_message(message: Any, _data: Any) -> None:
        kind = message.get("type")
        if kind == "send":
            on_event(str(message.get("payload")))
        elif kind == "error":
            on_event("ERROR: " + str(message.get("stack") or message.get("description")))

    def on_log(_level: str, text: str) -> None:
        # console.log() from the bypass script (e.g. "[pin] ... bypass") is
        # delivered through frida's log handler, not the message channel; route
        # it to on_event too so the hook activity is actually visible.
        on_event(text)

    def run_once() -> None:
        gone.clear()
        pid = device.spawn([package])
        session = device.attach(pid)
        session.on("detached", lambda *_a: gone.set())
        script = session.create_script(source)
        script.on("message", on_message)
        script.set_log_handler(on_log)
        script.load()
        device.resume(pid)
        on_event(f"[frida] spawned pid={pid}, bypass AKTİF (auto-respawn, Ctrl+C=dur)")
        gone.wait()
        on_event("[frida] app kapandı, yeniden spawn...")

    while True:
        try:
            run_once()
        except Exception as exc:  # keep the daemon alive across transient frida errors
            on_event(f"[frida] hata: {exc} ({respawn_delay_seconds:.0f}sn sonra tekrar)")
        time.sleep(respawn_delay_seconds)


def start_frida_bypass(
    adb: AdbClient,
    *,
    package: str,
    script_path: Path,
    server_local: Path,
    device_path: str,
    on_event: EventSink = print,
) -> None:
    """One call: ensure frida-server is up, then spawn the app under the bypass
    and block. Used by the CLI's --frida-bypass path."""
    ensure_frida_server(
        adb, server_local=server_local, device_path=device_path, on_event=on_event
    )
    run_bypass(package=package, script_path=script_path, on_event=on_event)
