from autoavd.adb import AdbClient
from autoavd.ca_cert import install_ca_certificate, install_ca_certificate_tmpfs
from autoavd.config import Settings
from autoavd.errors import AdbCommandError, AdbTimeoutError
from autoavd.models import Check, CheckReport

_HTTP_PROXY_SETTING = "http_proxy"


def ensure_device_environment(
    adb: AdbClient,
    *,
    proxy_host_port: str,
    reboot_wait_timeout_seconds: float = 120.0,
    remount_system: bool = True,
) -> list[Check]:
    """Root the device, disable dm-verity (rebooting if that's required), remount
    /system read-write, and set the device's global HTTP proxy - the exact
    manual sequence a rooted emulator needs against Burp/mitmproxy/any
    intercepting proxy, automated with a per-step pass/fail report instead of
    tribal knowledge. Each step is attempted independently so one failure
    doesn't hide the status of the others.
    """
    checks: list[Check] = []

    checks.append(_adb_version_check(adb))
    device_check = _device_connected_check(adb)
    checks.append(device_check)
    if device_check.status == "fail":
        # No point attempting root/remount/proxy against a device that isn't there.
        return checks

    checks.append(_root_check(adb))
    if remount_system:
        checks.append(_disable_verity_check(adb, reboot_wait_timeout_seconds))
        checks.append(_remount_check(adb))
    checks.append(_proxy_check(adb, proxy_host_port))
    return checks


def _adb_version_check(adb: AdbClient) -> Check:
    try:
        version = adb.adb_version()
    except (AdbCommandError, AdbTimeoutError) as exc:
        return Check(name="adb_binary", status="fail", message=f"adb binary is not usable: {exc}")
    return Check(
        name="adb_binary",
        status="pass",
        message="adb binary is usable.",
        details={"version": version},
    )


def _device_connected_check(adb: AdbClient) -> Check:
    try:
        devices = adb.list_devices()
    except (AdbCommandError, AdbTimeoutError) as exc:
        return Check(
            name="device_connected", status="fail", message=f"Could not list adb devices: {exc}"
        )
    online = [(serial, state) for serial, state in devices if state == "device"]
    if not online:
        return Check(
            name="device_connected",
            status="fail",
            message="No device is connected in 'device' state.",
            details={"devices": [f"{serial}:{state}" for serial, state in devices]},
        )
    return Check(
        name="device_connected",
        status="pass",
        message="At least one device is connected and online.",
        details={"devices": [serial for serial, _ in online]},
    )


def _root_check(adb: AdbClient) -> Check:
    try:
        root_output = adb.root()
        shell_id = adb.shell_id()
    except (AdbCommandError, AdbTimeoutError) as exc:
        return Check(name="root", status="fail", message=f"'adb root' failed: {exc}")
    if "uid=0" not in shell_id:
        return Check(
            name="root",
            status="fail",
            message="Device is not root after 'adb root' - it may not be a rootable build.",
            details={"root_output": root_output, "shell_id": shell_id},
        )
    return Check(
        name="root", status="pass", message="Device is rooted.", details={"shell_id": shell_id}
    )


def _disable_verity_check(adb: AdbClient, reboot_wait_timeout_seconds: float) -> Check:
    try:
        output = adb.disable_verity()
    except (AdbCommandError, AdbTimeoutError) as exc:
        return Check(
            name="disable_verity", status="fail", message=f"'adb disable-verity' failed: {exc}"
        )
    if "reboot" not in output.lower():
        return Check(
            name="disable_verity",
            status="pass",
            message="dm-verity is already disabled.",
            details={"output": output},
        )
    try:
        adb.reboot()
        adb.wait_for_device(reboot_wait_timeout_seconds)
        adb.wait_for_boot_completed(reboot_wait_timeout_seconds)
        adb.root()
    except (AdbCommandError, AdbTimeoutError) as exc:
        return Check(
            name="disable_verity",
            status="fail",
            message=f"dm-verity was disabled but the reboot to apply it failed: {exc}",
            details={"output": output},
        )
    return Check(
        name="disable_verity",
        status="pass",
        message="dm-verity was disabled and the device was rebooted for it to take effect.",
        details={"output": output},
    )


def _remount_check(adb: AdbClient) -> Check:
    try:
        output = adb.remount()
    except (AdbCommandError, AdbTimeoutError) as exc:
        return Check(name="remount", status="fail", message=f"'adb remount' failed: {exc}")
    if "remount succeeded" not in output.lower():
        return Check(
            name="remount",
            status="fail",
            message=(
                "'adb remount' did not report success. If this is an emulator, it likely "
                "needs to be started with the -writable-system flag."
            ),
            details={"output": output},
        )
    return Check(
        name="remount", status="pass", message="/system is mounted read-write.",
        details={"output": output},
    )


def _proxy_check(adb: AdbClient, proxy_host_port: str) -> Check:
    try:
        adb.set_global_setting(_HTTP_PROXY_SETTING, proxy_host_port)
        current = adb.get_global_setting(_HTTP_PROXY_SETTING)
    except (AdbCommandError, AdbTimeoutError) as exc:
        return Check(
            name="device_proxy", status="fail", message=f"Could not set the device proxy: {exc}"
        )
    if current != proxy_host_port:
        return Check(
            name="device_proxy",
            status="fail",
            message="Device global http_proxy does not match what was just set.",
            details={"expected": proxy_host_port, "actual": current},
        )
    return Check(
        name="device_proxy", status="pass", message="Device global HTTP proxy is set.",
        details={"proxy": current},
    )


def _device_internet_check(adb: AdbClient, settings: Settings) -> Check:
    """Raw device-side ICMP reachability, distinct from ``_proxy_check`` (which
    only confirms the global HTTP proxy *setting* matches, not that anything
    useful is listening on the other end). Deliberately a "warn", not a
    "fail": the Android emulator's default virtual networking (SLIRP/goldfish)
    very often does not forward ICMP echo to the outside world at all, even
    when TCP/HTTP(S) - what Burp interception actually needs - works fine.
    Treating this as fatal would flag a perfectly working setup as unhealthy.
    """
    host = settings.device_internet_check_host
    try:
        output = adb.ping(host, count=1)
    except (AdbCommandError, AdbTimeoutError) as exc:
        return Check(
            name="device_internet",
            status="warn",
            message=(
                f"Device could not ping {host}. This is commonly just the "
                "Android emulator's virtual network not forwarding ICMP - TCP/"
                "HTTP(S) traffic (what Burp interception needs) can still work "
                "fine even when ping fails, so this alone isn't conclusive. If "
                "HTTP(S) requests are also failing: this can follow right after "
                "starting the emulator (virtual network not up yet - retry in a "
                "few seconds), or mean the HTTP proxy is pointed at an address "
                "nothing is listening on."
            ),
            details={"error": str(exc)},
        )
    return Check(
        name="device_internet", status="pass", message="Device has network connectivity.",
        details={"output": output},
    )


def _reload_trust_store_check(adb: AdbClient, reboot_wait_timeout_seconds: float) -> Check:
    """Android reads /system/etc/security/cacerts once at boot and caches it -
    a certificate copied in while the device is already running sits there
    with correct ownership/context but is not yet trusted by system_server or
    by apps' own TrustManagers (nor shown under Settings > Trusted
    credentials > System) until the next boot. Without this, a `ca_cert:
    pass` would be misleading: the file is installed but not yet actually
    trusted, and the app launched right after would still hit TLS errors
    against the proxy.
    """
    try:
        adb.reboot()
        adb.wait_for_device(reboot_wait_timeout_seconds)
        adb.wait_for_boot_completed(reboot_wait_timeout_seconds)
        adb.root()
    except (AdbCommandError, AdbTimeoutError) as exc:
        return Check(
            name="ca_cert_trust_reload",
            status="warn",
            message=(
                f"CA certificate was installed but rebooting to make Android pick it up "
                f"failed ({exc}). Reboot the device manually before relying on the proxy - "
                "otherwise apps may still reject the certificate as untrusted even though "
                "it's present in the system store."
            ),
        )
    return Check(
        name="ca_cert_trust_reload",
        status="pass",
        message="Device was rebooted so the newly-installed CA certificate is trusted.",
    )


def bootstrap_environment(settings: Settings, adb: AdbClient) -> CheckReport:
    """Prepares the device for an intercepting proxy (Burp or otherwise):
    root/verity/remount, then point the device's global HTTP proxy at it and
    install its CA certificate as a system-trusted root.
    """
    checks = list(
        ensure_device_environment(
            adb,
            proxy_host_port=settings.proxy_host_port,
            reboot_wait_timeout_seconds=settings.reboot_wait_timeout_seconds,
            remount_system=settings.ca_install_method == "remount",
        )
    )

    device_missing = any(
        check.name == "device_connected" and check.status == "fail" for check in checks
    )
    if device_missing:
        return CheckReport(healthy=False, checks=checks)

    if settings.ca_cert_path is not None and settings.ca_install_method == "tmpfs":
        checks.append(install_ca_certificate_tmpfs(adb, settings.ca_cert_path))
    elif settings.ca_cert_path is not None:
        ca_check = install_ca_certificate(adb, settings.ca_cert_path)
        checks.append(ca_check)
        if ca_check.status == "pass" and not ca_check.details.get("already_installed"):
            checks.append(_reload_trust_store_check(adb, settings.reboot_wait_timeout_seconds))
    else:
        checks.append(
            Check(
                name="ca_cert",
                status="warn",
                message=(
                    "CA_CERT_PATH is not configured - the device proxy is set, but no "
                    "CA certificate was installed. HTTPS traffic will fail with "
                    "certificate errors until it's trusted some other way."
                ),
            )
        )

    checks.append(_device_internet_check(adb, settings))

    return CheckReport(healthy=not any(check.status == "fail" for check in checks), checks=checks)
