import json
import os
from pathlib import Path
from typing import Any

import typer
from rich.console import Console

from autoavd.adb import AdbClient
from autoavd.apk_library import get_apk_path, list_apks, register_apk
from autoavd.ca_cert import compute_android_cert_filename, load_certificate
from autoavd.config import Settings
from autoavd.device_setup import prepare_apk_for_burp
from autoavd.emulator import list_avds
from autoavd.errors import AutoAvdError
from autoavd.frida_bypass import start_frida_bypass
from autoavd.models import ApkLibraryEntry

app = typer.Typer(help="AutoAVD: one command from APK+AVD to a proxy-ready, running device.")
console = Console()

APK_PATH_OPTION = typer.Option(
    None,
    "--apk-path",
    help="APK file to add to the library (if not already there) and use.",
)
FRIDA_SCRIPT_OPTION = typer.Option(
    None,
    "--frida-script",
    help="Override the frida bypass JS script (default: FRIDA_BYPASS_SCRIPT).",
)
FRIDA_SERVER_OPTION = typer.Option(
    None,
    "--frida-server",
    help="Override the local frida-server binary to push (default: FRIDA_SERVER_LOCAL_PATH).",
)


@app.command("prepare-apk")
def prepare_apk(
    apk_id: str | None = typer.Option(None, "--apk-id", help="Existing APK library id."),
    apk_path: Path | None = APK_PATH_OPTION,
    avd: str | None = typer.Option(None, "--avd", help="AVD name to boot or reuse."),
    package: str | None = typer.Option(
        None, "--package", help="Override the package to launch (auto-detected by default)."
    ),
    adb_binary: str | None = typer.Option(
        None, "--adb-binary", help="Override ADB_BINARY for this run (e.g. a full adb.exe path)."
    ),
    emulator_binary: str | None = typer.Option(
        None, "--emulator-binary", help="Override EMULATOR_BINARY for this run."
    ),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip the confirmation prompt."),
    frida_bypass: bool = typer.Option(
        False,
        "--frida-bypass",
        help="After install/launch, start frida-server on the device and spawn the "
        "app under the JS bypass (root/emulator detection + TLS trust + SSL "
        "pinning). Blocks and keeps the app hooked until Ctrl+C. Requires the "
        "'frida' package: pip install frida==16.7.19 (must match the pushed "
        "frida-server).",
    ),
    frida_script: Path | None = FRIDA_SCRIPT_OPTION,
    frida_server: Path | None = FRIDA_SERVER_OPTION,
    output: Path | None = None,
) -> None:
    """One command, start to finish: pick an APK and an AVD, boot/reuse the
    emulator and wait for a *real* boot (not just adb transport) with
    frozen-device detection, bootstrap root/verity/remount/proxy/CA for an
    intercepting proxy (Burp or otherwise), then install and launch the app.

    Prints a clear pass/fail line per step as it runs, so a failure is
    immediately traceable to the step that caused it instead of one opaque
    error at the end. ADB_BINARY/EMULATOR_BINARY default to resolving via
    PATH; on a machine where they aren't on PATH (e.g. Windows with the SDK
    under %LOCALAPPDATA%), pass --adb-binary/--emulator-binary once, or set
    them in a .env file - both support %VAR%/$VAR expansion.
    """
    if adb_binary:
        os.environ["ADB_BINARY"] = adb_binary
    if emulator_binary:
        os.environ["EMULATOR_BINARY"] = emulator_binary
    settings = Settings()

    if apk_id and apk_path:
        raise typer.BadParameter(
            "Use either --apk-id or --apk-path, not both.", param_hint="--apk-path"
        )

    entry: ApkLibraryEntry
    if apk_path:
        if not apk_path.is_file():
            raise typer.BadParameter(
                f"APK file does not exist: {apk_path}", param_hint="--apk-path"
            )
        try:
            entry = register_apk(
                settings.apk_library_dir,
                apk_path,
                apk_path.name,
                max_entries=settings.apk_library_max_entries,
            )
        except AutoAvdError as exc:
            console.print(f"[red]{exc}[/red]")
            raise typer.Exit(code=1) from exc
    elif apk_id:
        entries_by_id = {e.apk_id: e for e in list_apks(settings.apk_library_dir)}
        if apk_id not in entries_by_id:
            raise typer.BadParameter(
                f"No APK with id '{apk_id}' in the library.", param_hint="--apk-id"
            )
        entry = entries_by_id[apk_id]
    else:
        entries = list_apks(settings.apk_library_dir)
        if not entries:
            console.print("[red]APK library is empty - pass --apk-path to add one.[/red]")
            raise typer.Exit(code=1)
        entry = _prompt_select_apk(entries)

    resolved_package = package or entry.package_name
    if not resolved_package:
        console.print(
            "[red]Could not auto-detect this APK's package name - "
            "pass --package explicitly.[/red]"
        )
        raise typer.Exit(code=1)
    resolved_apk_path = get_apk_path(settings.apk_library_dir, entry.apk_id)

    if avd:
        avd_name = avd
    else:
        try:
            avds = list_avds(settings)
        except AutoAvdError as exc:
            console.print(f"[red]Could not list AVDs: {exc}[/red]")
            raise typer.Exit(code=1) from exc
        if not avds:
            console.print("[red]No AVDs found ('emulator -list-avds' returned nothing).[/red]")
            raise typer.Exit(code=1)
        avd_name = _prompt_select_avd(avds)

    console.print(f"[cyan]APK: {entry.original_filename} (package: {resolved_package})[/cyan]")
    console.print(f"[cyan]AVD: {avd_name}[/cyan]")
    if not yes:
        typer.confirm("Continue?", abort=True)

    def adb_factory(serial: str | None) -> AdbClient:
        return AdbClient(settings, device_serial=serial)

    report = prepare_apk_for_burp(
        settings,
        adb_factory,
        avd_name=avd_name,
        apk_path=resolved_apk_path,
        package_name=resolved_package,
        on_step=_print_step,
    )
    _emit_json(report.model_dump(), output)
    if not report.healthy:
        raise typer.Exit(code=1)

    if frida_bypass:
        console.print(
            "[cyan]Starting frida bypass - spawning the app under the hooks "
            "(Ctrl+C to stop)...[/cyan]"
        )
        try:
            start_frida_bypass(
                AdbClient(settings),
                package=resolved_package,
                script_path=frida_script or settings.frida_bypass_script,
                server_local=frida_server or settings.frida_server_local_path,
                device_path=settings.frida_server_device_path,
                on_event=lambda line: console.print(line, markup=False, highlight=False),
            )
        except KeyboardInterrupt:
            console.print("\n[yellow]frida bypass stopped.[/yellow]")
        except AutoAvdError as exc:
            console.print(f"[red]{exc}[/red]")
            raise typer.Exit(code=1) from exc


@app.command("list-apks")
def list_apks_command() -> None:
    """List every APK currently in the local library."""
    settings = Settings()
    entries = list_apks(settings.apk_library_dir)
    if not entries:
        console.print("[yellow]APK library is empty.[/yellow]")
        return
    for entry in entries:
        label = entry.package_name or "(package unknown)"
        console.print(f"{entry.apk_id}  {label}  {entry.original_filename}")


@app.command("add-apk")
def add_apk_command(apk_path: Path) -> None:
    """Validate an APK, hash it, and add it to the local library."""
    settings = Settings()
    try:
        entry = register_apk(
            settings.apk_library_dir,
            apk_path,
            apk_path.name,
            max_entries=settings.apk_library_max_entries,
        )
    except AutoAvdError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc
    label = entry.package_name or "package unknown"
    console.print(f"[green]Added {entry.apk_id} ({label}).[/green]")


@app.command("cert-hash")
def cert_hash_command(cert_path: Path) -> None:
    """Print the Android system-trust-store filename (<hash>.0) for a CA
    certificate (PEM or DER - e.g. Burp's), so it can be pushed to
    /system/etc/security/cacerts/<hash>.0 by hand without recomputing the
    OpenSSL-compatible subject_hash_old value yourself."""
    if not cert_path.is_file():
        console.print(f"[red]Certificate file does not exist: {cert_path}[/red]")
        raise typer.Exit(code=1)
    try:
        certificate = load_certificate(cert_path.read_bytes())
    except ValueError as exc:
        console.print(f"[red]Could not parse certificate at {cert_path}: {exc}[/red]")
        raise typer.Exit(code=1) from exc
    console.print(compute_android_cert_filename(certificate))


@app.command("list-avds")
def list_avds_command() -> None:
    """List every AVD 'emulator -list-avds' knows about."""
    settings = Settings()
    try:
        avds = list_avds(settings)
    except AutoAvdError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc
    if not avds:
        console.print("[yellow]No AVDs found.[/yellow]")
        return
    for name in avds:
        console.print(name)


def _print_step(step: str, status: str, message: str) -> None:
    # "pass" is a step status literal here, not a password.
    color = {"running": "cyan", "pass": "green", "warn": "yellow", "fail": "red"}.get(  # nosec B105
        status, "white"
    )
    console.print(f"[{color}][{step}] {status}: {message}[/{color}]")


def _prompt_select_apk(entries: list[ApkLibraryEntry]) -> ApkLibraryEntry:
    console.print("[cyan]APK library:[/cyan]")
    for index, entry in enumerate(entries, start=1):
        label = entry.package_name or entry.original_filename
        console.print(f"  {index}. {label}  ({entry.apk_id}, {entry.original_filename})")
    choice: int = typer.prompt("Select an APK (number)", type=int)
    if not 1 <= choice <= len(entries):
        raise typer.BadParameter("Selection out of range.", param_hint="--apk-id")
    return entries[choice - 1]


def _prompt_select_avd(avds: list[str]) -> str:
    console.print("[cyan]Available AVDs:[/cyan]")
    for index, name in enumerate(avds, start=1):
        console.print(f"  {index}. {name}")
    choice: int = typer.prompt("Select an AVD (number)", type=int)
    if not 1 <= choice <= len(avds):
        raise typer.BadParameter("Selection out of range.", param_hint="--avd")
    return avds[choice - 1]


def _emit_json(payload: Any, output: Path | None = None) -> None:
    rendered = json.dumps(payload, ensure_ascii=False, indent=2)
    if output is None:
        console.print_json(rendered)
        return
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(f"{rendered}\n", encoding="utf-8")
    console.print(f"[green]Wrote output to {output}.[/green]")


if __name__ == "__main__":
    app()
