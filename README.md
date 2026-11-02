# AutoAVD

One command from "an APK and an AVD" to a rooted, proxy-ready, running device:

```bash
autoavd prepare-apk
```

It picks an APK (from a local library, or `--apk-path`) and an AVD, boots or
reuses the emulator, waits for a *real* boot (`sys.boot_completed=1`, not just
adb transport) with frozen-device detection, roots/disables verity/remounts
the device, points its global HTTP proxy at Burp (or any intercepting proxy),
installs the proxy's CA certificate into the system trust store, then
installs and launches the app. Every step prints a clear pass/fail line as it
runs.

Standalone Python/Typer tool - no web UI, no external services beyond `adb`
and `emulator`.

## Install

```bash
python -m venv .venv
source .venv/bin/activate          # .venv\Scripts\activate on Windows
pip install -e ".[dev]"
# optional: automatic package-name detection when adding an APK
pip install -e ".[mobile]"
```

## Configure `adb`/`emulator` when they aren't on PATH

Both accept `%VAR%`/`$VAR` expansion, so a per-user Windows SDK path works
without hardcoding a username. Set them in a `.env` file in the working
directory:

```env
ADB_BINARY=%LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe
EMULATOR_BINARY=%LOCALAPPDATA%\Android\Sdk\emulator\emulator.exe
```

or pass them per run:

```bash
autoavd prepare-apk --adb-binary "C:\Users\me\AppData\Local\Android\Sdk\platform-tools\adb.exe"
```

## Linux

`adb`/`emulator` are auto-detected from `ANDROID_HOME`, `ANDROID_SDK_ROOT` or
`~/Android/Sdk` (`%LOCALAPPDATA%\Android\Sdk` on Windows) when not on PATH -
no `.env` paths needed. Your user needs `/dev/kvm` access.

## CA install method

`CA_INSTALL_METHOD=remount` (default) disables dm-verity, remounts `/system`
and reboots - persistent, but recent emulator builds (37.x) boot-loop API 30
images after `disable-verity` with `vbmeta digest mismatch`.
`CA_INSTALL_METHOD=tmpfs` needs only root: it mounts a tmpfs over
`/system/etc/security/cacerts` with the existing certs plus yours. No verity
change, no reboot; gone after a reboot, so just re-run `prepare-apk`.
Works up to API 33.

If an AVD is already boot-looping from `disable-verity`, stop it and move the
AVD's `system.img.qcow2`/`vendor.img.qcow2` out of `~/.android/avd/<name>.avd/`
(user data is kept).

## Usage

```bash
# Interactive: pick from the APK library and the AVD list
autoavd prepare-apk

# Non-interactive
autoavd prepare-apk --apk-path app.apk --avd Pixel_6_2 --yes

# Point at Burp and trust its CA (put in .env, or export before running)
PROXY_HOST_PORT=10.0.2.2:8080
CA_CERT_PATH=/path/to/burp-ca.pem

# APK library management
autoavd add-apk app.apk
autoavd list-apks
autoavd list-avds
```

## Frida SSL-pinning / root-detection bypass

`--frida-bypass` extends `prepare-apk`: after the app is installed and
launched, it pushes/starts a `frida-server` on the device and then **spawns
the app under a Frida script** (`FRIDA_BYPASS_SCRIPT`, default
`.autoavd/frida/bypass.js`) that neutralises root/emulator detection, trusts
the proxy CA at the TLS layer, and defeats SSL public-key pinning. Spawning
(not attaching) guarantees the hooks are in place before the app's own checks
run. It keeps the app hooked and auto-respawns it until you press Ctrl+C.

```bash
# One cross-platform command (Windows and Linux) - same on both:
autoavd prepare-apk --apk-id <id> --avd Pixel_6 --yes --frida-bypass
python -m autoavd prepare-apk --apk-path app.apk --avd Pixel_6 --yes --frida-bypass
```

Requires the optional `frida` package, **pinned to match the pushed
`frida-server`** (Frida 17's agent crashes on spawn of some RN apps on x86_64):

```bash
pip install "autoavd[frida]"     # installs frida==16.7.19
```

Relevant settings (`.env` or flags): `FRIDA_BYPASS_SCRIPT` / `--frida-script`,
`FRIDA_SERVER_LOCAL_PATH` / `--frida-server` (the `frida-server` binary to push,
must match the device ABI), `FRIDA_SERVER_DEVICE_PATH`. The bypass uses the
device's existing root (`adb root`), so no `su`/reboot is needed, and nothing
about it is OS-specific - the `frida-server` binary is an Android ELF pushed
over adb and the host talks to it through the Frida Python bindings.

## Why "prepare-apk" doesn't just hang on a stuck emulator

ARM64-translated system images (needed for APKs with arm-only native
libraries) boot much slower than a native x86_64 image, and can genuinely
freeze after a reboot. `adb wait-for-device` only proves the adb *transport*
connected once - it says nothing about a device that goes (or stays)
`offline` afterward. `prepare-apk` instead polls `adb devices` for the
device's own line while waiting for `sys.boot_completed=1`; if it stays
offline (or vanishes) for longer than `OFFLINE_FREEZE_SECONDS` (default 240s),
it raises a distinct, actionable error telling you to cold-boot instead of
silently waiting out the full timeout.

## Multiple devices

Every adb call is scoped with `-s <serial>` once a target device is resolved,
so having more than one emulator/device connected never produces adb's
"more than one device/emulator" error.

## Development

```bash
ruff check src tests
mypy src/autoavd
pytest --cov=autoavd --cov-report=term-missing --cov-fail-under=65
bandit -q -r src/autoavd
```
