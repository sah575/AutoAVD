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
