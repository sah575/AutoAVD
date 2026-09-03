import hashlib
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from autoavd.adb import AdbClient
from autoavd.errors import AdbCommandError, AdbTimeoutError
from autoavd.models import Check

_SYSTEM_CACERTS_DIR = "/system/etc/security/cacerts"
_SDCARD_STAGING_DIR = "/sdcard"


def compute_android_cert_filename(certificate: x509.Certificate) -> str:
    """Reproduce OpenSSL's ``-subject_hash_old`` naming scheme (verified byte-
    for-byte against ``openssl x509 -subject_hash_old`` for both PEM and DER
    input). Android's legacy system CA store (``/system/etc/security/cacerts``)
    looks certificates up by ``<8-hex-digit-hash>.0``, where the hash is the
    first 4 bytes of the MD5 digest of the DER-encoded subject name, read as a
    little-endian uint32.
    """
    subject_der = certificate.subject.public_bytes()
    # Replicates OpenSSL's own (MD5-based) legacy cert-store lookup hash - not a
    # security use of MD5, just matching a fixed on-disk naming convention.
    digest = hashlib.md5(subject_der, usedforsecurity=False).digest()  # nosec B324
    hash_value = int.from_bytes(digest[:4], byteorder="little")
    return f"{hash_value:08x}.0"


def load_certificate(cert_bytes: bytes) -> x509.Certificate:
    """Load a CA certificate from raw PEM or DER bytes - autodetected by
    whether the content starts with a PEM header. Public so callers (e.g. the
    CLI's ``cert-hash`` command) can compute an Android cert filename without
    duplicating this detection logic."""
    if cert_bytes.lstrip().startswith(b"-----BEGIN"):
        return x509.load_pem_x509_certificate(cert_bytes)
    return x509.load_der_x509_certificate(cert_bytes)


def install_ca_certificate(adb: AdbClient, cert_path: Path) -> Check:
    """Install a CA certificate (PEM or DER - e.g. Burp's, exported from Proxy
    > Options > Import/Export CA certificate) into the device's system trust
    store, so proxied HTTPS traffic is trusted without per-app "network
    security config" workarounds a user-installed cert would need. Requires
    /system to already be mounted read-write - this function does not attempt
    that itself.
    """
    if not cert_path.is_file():
        return Check(
            name="ca_cert",
            status="fail",
            message=f"Configured CA certificate file does not exist: {cert_path}",
        )

    try:
        certificate = load_certificate(cert_path.read_bytes())
    except ValueError as exc:
        return Check(
            name="ca_cert",
            status="fail",
            message=f"Could not parse CA certificate at {cert_path}: {exc}",
        )

    filename = compute_android_cert_filename(certificate)
    pem_bytes = certificate.public_bytes(serialization.Encoding.PEM)
    remote_sdcard_path = f"{_SDCARD_STAGING_DIR}/{filename}"
    remote_system_path = f"{_SYSTEM_CACERTS_DIR}/{filename}"

    try:
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as handle:
            handle.write(pem_bytes)
            local_pem_path = Path(handle.name)
        try:
            adb.push_file(local_pem_path, remote_sdcard_path)
        finally:
            local_pem_path.unlink(missing_ok=True)
        adb.copy_file(remote_sdcard_path, remote_system_path)
        adb.chmod(remote_system_path, "644")
    except (AdbCommandError, AdbTimeoutError) as exc:
        return Check(
            name="ca_cert",
            status="fail",
            message=f"Could not install the CA certificate onto the device: {exc}",
        )

    try:
        adb.restorecon(remote_system_path)
    except (AdbCommandError, AdbTimeoutError) as exc:
        return Check(
            name="ca_cert",
            status="warn",
            message=(
                "CA certificate file was copied into the system trust store, but "
                f"relabeling its SELinux context failed ({exc}). Under SELinux "
                "enforcing mode a file copied in via `cp` can keep the context of "
                "its source location (e.g. /sdcard's) instead of the destination "
                "directory's `system_file` - Android then silently refuses to "
                "trust the cert even though it's present with correct "
                f"permissions. Try `adb shell restorecon -v {remote_system_path}` "
                "manually."
            ),
            details={"filename": filename, "system_path": remote_system_path},
        )

    return Check(
        name="ca_cert",
        status="pass",
        message="CA certificate installed into the device's system trust store.",
        details={"filename": filename, "system_path": remote_system_path},
    )
