from pathlib import Path

from autoavd.config import Settings
from autoavd.environment import bootstrap_environment, ensure_device_environment
from autoavd.errors import AdbCommandError


class _FakeEnvAdbClient:
    """Duck-typed stand-in for AdbClient exposing only the environment-bootstrap
    methods, scripted per-call."""

    def __init__(
        self,
        *,
        devices: list[tuple[str, str]] | None = None,
        root_output: str = "restarting adbd as root",
        shell_id_output: str = "uid=0(root) gid=0(root)",
        disable_verity_output: str = "verity is already disabled",
        remount_output: str = "remount succeeded",
        ping_output: str = "1 packets transmitted, 1 received",
        raise_on: set[str] | None = None,
        existing_cert_file: bytes | None = None,
    ) -> None:
        self._devices = devices if devices is not None else [("emulator-5554", "device")]
        self._root_output = root_output
        self._shell_id_output = shell_id_output
        self._disable_verity_output = disable_verity_output
        self._remount_output = remount_output
        self._ping_output = ping_output
        self._raise_on = raise_on or set()
        self.reboot_calls = 0
        self.wait_for_device_calls: list[float] = []
        self.wait_for_boot_completed_calls: list[float] = []
        self.root_calls = 0
        self._global_settings: dict[str, str] = {}
        self.pushed: list[tuple[str, str]] = []
        self.copied: list[tuple[str, str]] = []
        self.chmodded: list[tuple[str, str]] = []
        self.restoreconned: list[str] = []
        self._existing_cert_file = existing_cert_file

    def _maybe_raise(self, name: str) -> None:
        if name in self._raise_on:
            raise AdbCommandError(f"{name} failed")

    def adb_version(self) -> str:
        self._maybe_raise("adb_version")
        return "Android Debug Bridge version 1.0.41"

    def list_devices(self) -> list[tuple[str, str]]:
        self._maybe_raise("list_devices")
        return self._devices

    def root(self) -> str:
        self._maybe_raise("root")
        self.root_calls += 1
        return self._root_output

    def shell_id(self) -> str:
        self._maybe_raise("shell_id")
        return self._shell_id_output

    def disable_verity(self) -> str:
        self._maybe_raise("disable_verity")
        return self._disable_verity_output

    def reboot(self) -> None:
        self._maybe_raise("reboot")
        self.reboot_calls += 1

    def wait_for_device(self, timeout_seconds: float) -> None:
        self._maybe_raise("wait_for_device")
        self.wait_for_device_calls.append(timeout_seconds)

    def wait_for_boot_completed(self, timeout_seconds: float) -> None:
        self._maybe_raise("wait_for_boot_completed")
        self.wait_for_boot_completed_calls.append(timeout_seconds)

    def remount(self) -> str:
        self._maybe_raise("remount")
        return self._remount_output

    def set_global_setting(self, key: str, value: str) -> None:
        self._maybe_raise("set_global_setting")
        self._global_settings[key] = value

    def get_global_setting(self, key: str) -> str:
        self._maybe_raise("get_global_setting")
        return self._global_settings.get(key, "")

    def ping(self, host: str, *, count: int = 1) -> str:
        self._maybe_raise("ping")
        return self._ping_output

    def push_file(self, local: Path, remote: str) -> None:
        self._maybe_raise("push_file")
        self.pushed.append((str(local), remote))

    def copy_file(self, src: str, dst: str) -> None:
        self._maybe_raise("copy_file")
        self.copied.append((src, dst))

    def chmod(self, path: str, mode: str) -> None:
        self._maybe_raise("chmod")
        self.chmodded.append((path, mode))

    def restorecon(self, path: str) -> None:
        self._maybe_raise("restorecon")
        self.restoreconned.append(path)

    def file_exists(self, path: str) -> bool:
        self._maybe_raise("file_exists")
        return self._existing_cert_file is not None

    def read_file(self, path: str) -> bytes:
        self._maybe_raise("read_file")
        if self._existing_cert_file is None:
            raise AdbCommandError("no such file")
        return self._existing_cert_file


def _statuses(checks: list) -> dict[str, str]:  # type: ignore[type-arg]
    return {check.name: check.status for check in checks}


def test_ensure_device_environment_all_checks_pass() -> None:
    adb = _FakeEnvAdbClient()

    checks = ensure_device_environment(adb, proxy_host_port="10.0.2.2:8080")  # type: ignore[arg-type]

    statuses = _statuses(checks)
    assert statuses == {
        "adb_binary": "pass",
        "device_connected": "pass",
        "root": "pass",
        "disable_verity": "pass",
        "remount": "pass",
        "device_proxy": "pass",
    }


def test_ensure_device_environment_stops_early_when_no_device_connected() -> None:
    adb = _FakeEnvAdbClient(devices=[])

    checks = ensure_device_environment(adb, proxy_host_port="10.0.2.2:8080")  # type: ignore[arg-type]

    statuses = _statuses(checks)
    assert statuses == {"adb_binary": "pass", "device_connected": "fail"}


def test_ensure_device_environment_flags_non_root_device() -> None:
    adb = _FakeEnvAdbClient(shell_id_output="uid=2000(shell) gid=2000(shell)")

    checks = ensure_device_environment(adb, proxy_host_port="10.0.2.2:8080")  # type: ignore[arg-type]

    assert _statuses(checks)["root"] == "fail"


def test_ensure_device_environment_reboots_when_verity_disable_requires_it() -> None:
    adb = _FakeEnvAdbClient(
        disable_verity_output=(
            "Verity disabled on /system\nNow reboot your device for the change to take effect."
        )
    )

    checks = ensure_device_environment(  # type: ignore[arg-type]
        adb, proxy_host_port="10.0.2.2:8080", reboot_wait_timeout_seconds=45.0
    )

    assert _statuses(checks)["disable_verity"] == "pass"
    assert adb.reboot_calls == 1
    assert adb.wait_for_device_calls == [45.0]
    assert adb.wait_for_boot_completed_calls == [45.0]
    assert adb.root_calls == 2  # once up front, once again after the reboot


def test_ensure_device_environment_fails_when_boot_never_completes_after_reboot() -> None:
    adb = _FakeEnvAdbClient(
        disable_verity_output=(
            "Verity disabled on /system\nNow reboot your device for the change to take effect."
        ),
        raise_on={"wait_for_boot_completed"},
    )

    checks = ensure_device_environment(adb, proxy_host_port="10.0.2.2:8080")  # type: ignore[arg-type]

    assert _statuses(checks)["disable_verity"] == "fail"
    assert adb.reboot_calls == 1
    assert adb.root_calls == 1  # only the up-front root, not the post-reboot one


def test_ensure_device_environment_flags_remount_failure_as_writable_system_hint() -> None:
    adb = _FakeEnvAdbClient(
        remount_output="remount failed: Permission denied\navb_ops_user.cpp: Error writing data"
    )

    checks = ensure_device_environment(adb, proxy_host_port="10.0.2.2:8080")  # type: ignore[arg-type]

    remount_check = next(c for c in checks if c.name == "remount")
    assert remount_check.status == "fail"
    assert "-writable-system" in remount_check.message


def test_ensure_device_environment_flags_proxy_mismatch() -> None:
    class _WrongProxyAdb(_FakeEnvAdbClient):
        def get_global_setting(self, key: str) -> str:
            return "not-what-we-set"

    adb = _WrongProxyAdb()

    checks = ensure_device_environment(adb, proxy_host_port="10.0.2.2:8080")  # type: ignore[arg-type]

    assert _statuses(checks)["device_proxy"] == "fail"


def test_ensure_device_environment_reports_adb_error_without_raising() -> None:
    adb = _FakeEnvAdbClient(raise_on={"root"})

    checks = ensure_device_environment(adb, proxy_host_port="10.0.2.2:8080")  # type: ignore[arg-type]

    assert _statuses(checks)["root"] == "fail"


def _generate_ca_cert(path: Path) -> Path:
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AutoAVD Env Test CA")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.UTC))
        .not_valid_after(datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path


def test_bootstrap_environment_sets_proxy_and_warns_without_cert(tmp_path: Path) -> None:
    adb = _FakeEnvAdbClient()
    settings = Settings(_env_file=None)

    report = bootstrap_environment(settings, adb)  # type: ignore[arg-type]

    statuses = _statuses(report.checks)
    assert statuses["device_proxy"] == "pass"
    assert statuses["ca_cert"] == "warn"
    assert statuses["device_internet"] == "pass"
    assert report.healthy is True
    assert adb.get_global_setting("http_proxy") == settings.proxy_host_port


def test_bootstrap_environment_warns_not_fails_when_ping_is_blocked() -> None:
    """The Android emulator's default networking very often doesn't forward
    ICMP even when TCP/HTTP(S) - what Burp interception actually needs -
    works fine, so a failed ping alone must not flag the whole run unhealthy."""
    adb = _FakeEnvAdbClient(raise_on={"ping"})
    settings = Settings(_env_file=None)

    report = bootstrap_environment(settings, adb)  # type: ignore[arg-type]

    statuses = _statuses(report.checks)
    assert statuses["device_internet"] == "warn"
    assert report.healthy is True


def test_bootstrap_environment_installs_configured_cert(tmp_path: Path) -> None:
    cert_path = _generate_ca_cert(tmp_path / "ca.pem")
    adb = _FakeEnvAdbClient()
    settings = Settings(_env_file=None, ca_cert_path=cert_path)

    report = bootstrap_environment(settings, adb)  # type: ignore[arg-type]

    statuses = _statuses(report.checks)
    assert statuses["ca_cert"] == "pass"
    assert len(adb.pushed) == 1
    assert len(adb.copied) == 1
    assert len(adb.chmodded) == 1
    assert report.healthy is True


def test_bootstrap_environment_reboots_to_make_the_new_cert_trusted(tmp_path: Path) -> None:
    """Android only picks up /system/etc/security/cacerts at boot - a cert
    copied in while the device is already running isn't actually trusted
    (nor shown under Trusted credentials > System) until the next boot, even
    though the install itself reports pass."""
    cert_path = _generate_ca_cert(tmp_path / "ca.pem")
    adb = _FakeEnvAdbClient()
    settings = Settings(_env_file=None, ca_cert_path=cert_path, reboot_wait_timeout_seconds=45.0)

    report = bootstrap_environment(settings, adb)  # type: ignore[arg-type]

    statuses = _statuses(report.checks)
    assert statuses["ca_cert_trust_reload"] == "pass"
    assert adb.reboot_calls == 1
    assert adb.wait_for_device_calls == [45.0]
    assert adb.wait_for_boot_completed_calls == [45.0]
    assert adb.root_calls == 2  # once up front, once again after the reboot
    assert report.healthy is True


def test_bootstrap_environment_skips_reboot_when_cert_already_installed(tmp_path: Path) -> None:
    """The whole point of the already-installed check: a repeat run against a
    device that still has the cert from a previous run must not pay for
    another full reboot just to re-confirm trust that was already
    established."""
    cert_path = _generate_ca_cert(tmp_path / "ca.pem")
    from cryptography.hazmat.primitives import serialization

    from autoavd.ca_cert import load_certificate

    pem_bytes = load_certificate(cert_path.read_bytes()).public_bytes(serialization.Encoding.PEM)
    adb = _FakeEnvAdbClient(existing_cert_file=pem_bytes)
    settings = Settings(_env_file=None, ca_cert_path=cert_path)

    report = bootstrap_environment(settings, adb)  # type: ignore[arg-type]

    statuses = _statuses(report.checks)
    assert statuses["ca_cert"] == "pass"
    assert "ca_cert_trust_reload" not in statuses
    assert adb.reboot_calls == 0
    assert adb.pushed == []
    assert report.healthy is True


def test_bootstrap_environment_warns_when_post_cert_reboot_fails(tmp_path: Path) -> None:
    cert_path = _generate_ca_cert(tmp_path / "ca.pem")
    adb = _FakeEnvAdbClient(raise_on={"wait_for_boot_completed"})
    settings = Settings(_env_file=None, ca_cert_path=cert_path)

    report = bootstrap_environment(settings, adb)  # type: ignore[arg-type]

    statuses = _statuses(report.checks)
    assert statuses["ca_cert"] == "pass"
    assert statuses["ca_cert_trust_reload"] == "warn"
    assert report.healthy is True  # a warn must not flag the whole run unhealthy


def test_bootstrap_environment_does_not_reboot_when_cert_install_fails() -> None:
    adb = _FakeEnvAdbClient()
    settings = Settings(_env_file=None, ca_cert_path=Path("/nonexistent/ca.pem"))

    report = bootstrap_environment(settings, adb)  # type: ignore[arg-type]

    statuses = _statuses(report.checks)
    assert statuses["ca_cert"] == "fail"
    assert "ca_cert_trust_reload" not in statuses
    assert adb.reboot_calls == 0
    assert report.healthy is False


def test_bootstrap_environment_stops_early_when_no_device_connected() -> None:
    adb = _FakeEnvAdbClient(devices=[])
    settings = Settings(_env_file=None)

    report = bootstrap_environment(settings, adb)  # type: ignore[arg-type]

    statuses = _statuses(report.checks)
    assert statuses == {"adb_binary": "pass", "device_connected": "fail"}
    assert report.healthy is False
