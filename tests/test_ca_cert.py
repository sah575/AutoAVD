import datetime
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from autoavd.ca_cert import (
    compute_android_cert_filename,
    install_ca_certificate,
    install_ca_certificate_tmpfs,
    load_certificate,
)
from autoavd.errors import AdbCommandError


def _generate_self_signed_cert(path: Path, *, common_name: str = "AutoAVD Test CA") -> Path:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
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


def test_compute_android_cert_filename_has_expected_shape(tmp_path: Path) -> None:
    cert_path = _generate_self_signed_cert(tmp_path / "cert.pem")
    certificate = load_certificate(cert_path.read_bytes())

    filename = compute_android_cert_filename(certificate)

    assert re.fullmatch(r"[0-9a-f]{8}\.0", filename)


def test_compute_android_cert_filename_matches_openssl_subject_hash_old(tmp_path: Path) -> None:
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("openssl binary not available in this environment")

    key_path = tmp_path / "key.pem"
    cert_path = tmp_path / "cert.pem"
    subprocess.run(  # noqa: S603
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/C=TR/O=AutoAVDTest/CN=AutoAVD Test CA",
        ],
        check=True,
        capture_output=True,
    )
    expected = subprocess.run(  # noqa: S603
        [openssl, "x509", "-in", str(cert_path), "-noout", "-subject_hash_old"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    certificate = load_certificate(cert_path.read_bytes())
    filename = compute_android_cert_filename(certificate)

    assert filename == f"{expected}.0"


def test_compute_android_cert_filename_matches_openssl_for_der_input(tmp_path: Path) -> None:
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("openssl binary not available in this environment")

    key_path = tmp_path / "key.pem"
    cert_path = tmp_path / "cert.pem"
    der_path = tmp_path / "cert.der"
    subprocess.run(  # noqa: S603
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/C=TR/O=AutoAVDTest/CN=AutoAVD Test CA DER",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(  # noqa: S603
        [openssl, "x509", "-in", str(cert_path), "-outform", "DER", "-out", str(der_path)],
        check=True,
        capture_output=True,
    )
    expected = subprocess.run(  # noqa: S603
        [openssl, "x509", "-in", str(der_path), "-inform", "DER", "-noout", "-subject_hash_old"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    certificate = load_certificate(der_path.read_bytes())
    filename = compute_android_cert_filename(certificate)

    assert filename == f"{expected}.0"


class _FakeCertAdbClient:
    def __init__(
        self, *, raise_on: set[str] | None = None, existing_file: bytes | None = None
    ) -> None:
        self.pushed: list[tuple[str, str]] = []
        self.copied: list[tuple[str, str]] = []
        self.chmodded: list[tuple[str, str]] = []
        self.restoreconned: list[str] = []
        self._raise_on = raise_on or set()
        self._existing_file = existing_file

    def file_exists(self, path: str) -> bool:
        if "file_exists" in self._raise_on:
            raise AdbCommandError("test -e failed")
        return self._existing_file is not None

    def read_file(self, path: str) -> bytes:
        if "read_file" in self._raise_on or self._existing_file is None:
            raise AdbCommandError("no such file")
        return self._existing_file

    def push_file(self, local: Path, remote: str) -> None:
        if "push_file" in self._raise_on:
            raise AdbCommandError("push failed")
        self.pushed.append((str(local), remote))

    def copy_file(self, src: str, dst: str) -> None:
        if "copy_file" in self._raise_on:
            raise AdbCommandError("cp failed")
        self.copied.append((src, dst))

    def chmod(self, path: str, mode: str) -> None:
        if "chmod" in self._raise_on:
            raise AdbCommandError("chmod failed")
        self.chmodded.append((path, mode))

    def restorecon(self, path: str) -> None:
        if "restorecon" in self._raise_on:
            raise AdbCommandError("restorecon failed")
        self.restoreconned.append(path)


def test_install_ca_certificate_pushes_copies_and_chmods(tmp_path: Path) -> None:
    cert_path = _generate_self_signed_cert(tmp_path / "burp-ca.der")
    adb = _FakeCertAdbClient()

    check = install_ca_certificate(adb, cert_path)  # type: ignore[arg-type]

    assert check.status == "pass"
    assert check.name == "ca_cert"
    filename = check.details["filename"]
    assert re.fullmatch(r"[0-9a-f]{8}\.0", filename)
    assert adb.pushed[0][1] == f"/sdcard/{filename}"
    assert adb.copied == [(f"/sdcard/{filename}", f"/system/etc/security/cacerts/{filename}")]
    assert adb.chmodded == [(f"/system/etc/security/cacerts/{filename}", "644")]
    assert adb.restoreconned == [f"/system/etc/security/cacerts/{filename}"]


def test_install_ca_certificate_fails_when_file_missing(tmp_path: Path) -> None:
    adb = _FakeCertAdbClient()

    check = install_ca_certificate(adb, tmp_path / "does-not-exist.pem")  # type: ignore[arg-type]

    assert check.status == "fail"
    assert "does not exist" in check.message


def test_install_ca_certificate_fails_on_unparseable_content(tmp_path: Path) -> None:
    bad_cert = tmp_path / "bad.pem"
    bad_cert.write_bytes(b"not a certificate")
    adb = _FakeCertAdbClient()

    check = install_ca_certificate(adb, bad_cert)  # type: ignore[arg-type]

    assert check.status == "fail"
    assert "Could not parse" in check.message


def test_install_ca_certificate_fails_when_adb_push_errors(tmp_path: Path) -> None:
    cert_path = _generate_self_signed_cert(tmp_path / "cert.pem")
    adb = _FakeCertAdbClient(raise_on={"push_file"})

    check = install_ca_certificate(adb, cert_path)  # type: ignore[arg-type]

    assert check.status == "fail"
    assert "Could not install" in check.message


def test_install_ca_certificate_skips_reinstall_when_already_present(tmp_path: Path) -> None:
    """A repeat run against a device that already has this exact cert must not
    re-push/copy/chmod/restorecon it - that would be pure waste, and
    bootstrap_environment uses this check's `already_installed` detail to
    also skip the reboot that would otherwise follow."""
    cert_path = _generate_self_signed_cert(tmp_path / "burp-ca.der")
    certificate = load_certificate(cert_path.read_bytes())
    pem_bytes = certificate.public_bytes(serialization.Encoding.PEM)
    adb = _FakeCertAdbClient(existing_file=pem_bytes)

    check = install_ca_certificate(adb, cert_path)  # type: ignore[arg-type]

    assert check.status == "pass"
    assert check.details["already_installed"] is True
    assert adb.pushed == []
    assert adb.copied == []
    assert adb.chmodded == []
    assert adb.restoreconned == []


def test_install_ca_certificate_reinstalls_when_existing_file_differs(tmp_path: Path) -> None:
    """A different cert already sitting at that path (e.g. from a previous,
    unrelated proxy setup) must still trigger a real reinstall rather than a
    false-positive skip."""
    cert_path = _generate_self_signed_cert(tmp_path / "burp-ca.der")
    adb = _FakeCertAdbClient(existing_file=b"-----BEGIN CERTIFICATE-----\nnot-the-same\n")

    check = install_ca_certificate(adb, cert_path)  # type: ignore[arg-type]

    assert check.status == "pass"
    assert "already_installed" not in check.details
    assert adb.pushed


def test_install_ca_certificate_warns_when_restorecon_fails(tmp_path: Path) -> None:
    """The file is still copied into place with correct permissions - only the
    SELinux relabel failed - so this is a warn (cert may silently be untrusted),
    not a hard fail (the earlier steps that actually write the file did
    succeed)."""
    cert_path = _generate_self_signed_cert(tmp_path / "cert.pem")
    adb = _FakeCertAdbClient(raise_on={"restorecon"})

    check = install_ca_certificate(adb, cert_path)  # type: ignore[arg-type]

    assert check.status == "warn"
    assert "SELinux" in check.message
    assert adb.chmodded  # earlier steps still ran


class _FakeTmpfsAdbClient(_FakeCertAdbClient):
    """Simulates the tmpfs mount: after the script runs, the pushed cert is
    what the system store path reads back."""

    def __init__(self, **kwargs: object) -> None:
        super().__init__(**kwargs)  # type: ignore[arg-type]
        self.scripts: list[str] = []

    def shell_script(self, script: str) -> str:
        if "shell_script" in self._raise_on:
            raise AdbCommandError("mount failed")
        self.scripts.append(script)
        self._existing_file = Path(self.pushed[-1][0] + ".copy").read_bytes()
        return ""

    def push_file(self, local: Path, remote: str) -> None:
        super().push_file(local, remote)
        Path(str(local) + ".copy").write_bytes(local.read_bytes())


def test_install_ca_certificate_tmpfs_mounts_without_touching_system(tmp_path: Path) -> None:
    cert_path = _generate_self_signed_cert(tmp_path / "burp-ca.der")
    adb = _FakeTmpfsAdbClient()

    check = install_ca_certificate_tmpfs(adb, cert_path)  # type: ignore[arg-type]

    assert check.status == "pass"
    filename = check.details["filename"]
    assert adb.pushed[0][1] == f"/data/local/tmp/{filename}"
    assert "mount -t tmpfs tmpfs /system/etc/security/cacerts" in adb.scripts[0]
    assert "chcon u:object_r:system_file:s0" in adb.scripts[0]
    assert adb.copied == [] and adb.restoreconned == []


def test_install_ca_certificate_tmpfs_fails_when_mount_errors(tmp_path: Path) -> None:
    cert_path = _generate_self_signed_cert(tmp_path / "burp-ca.der")
    adb = _FakeTmpfsAdbClient(raise_on={"shell_script"})

    check = install_ca_certificate_tmpfs(adb, cert_path)  # type: ignore[arg-type]

    assert check.status == "fail"
