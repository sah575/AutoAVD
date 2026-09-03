import datetime
import re
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from typer.testing import CliRunner

from autoavd.cli import app

runner = CliRunner()


def _generate_self_signed_cert(path: Path) -> Path:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AutoAVD CLI Test CA")])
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


def test_cert_hash_command_prints_android_filename(tmp_path: Path) -> None:
    cert_path = _generate_self_signed_cert(tmp_path / "burp-ca.pem")

    result = runner.invoke(app, ["cert-hash", str(cert_path)])

    assert result.exit_code == 0
    assert re.fullmatch(r"[0-9a-f]{8}\.0\n", result.stdout)


def test_cert_hash_command_fails_when_file_missing(tmp_path: Path) -> None:
    result = runner.invoke(app, ["cert-hash", str(tmp_path / "missing.pem")])

    assert result.exit_code == 1
    assert "does not exist" in result.stdout


def test_cert_hash_command_fails_on_unparseable_content(tmp_path: Path) -> None:
    bad_cert = tmp_path / "bad.pem"
    bad_cert.write_bytes(b"not a certificate")

    result = runner.invoke(app, ["cert-hash", str(bad_cert)])

    assert result.exit_code == 1
    assert "Could not parse" in result.stdout
