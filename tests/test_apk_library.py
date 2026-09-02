import zipfile
from pathlib import Path

import pytest

from autoavd.apk_library import (
    compute_sha256,
    get_apk_path,
    list_apks,
    register_apk,
    validate_apk_zip,
)
from autoavd.errors import ApkValidationError


def _write_fake_apk(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"fake-manifest")
        archive.writestr("classes.dex", b"fake-dex")
    return path


def test_validate_apk_zip_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ApkValidationError, match="does not exist"):
        validate_apk_zip(tmp_path / "missing.apk")


def test_validate_apk_zip_rejects_non_zip_content(tmp_path: Path) -> None:
    bad = tmp_path / "bad.apk"
    bad.write_bytes(b"not a zip")

    with pytest.raises(ApkValidationError, match="not a valid ZIP"):
        validate_apk_zip(bad)


def test_validate_apk_zip_rejects_path_traversal(tmp_path: Path) -> None:
    apk = tmp_path / "evil.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("../../etc/passwd", b"evil")

    with pytest.raises(ApkValidationError, match="unsafe path"):
        validate_apk_zip(apk)


def test_validate_apk_zip_accepts_well_formed_apk(tmp_path: Path) -> None:
    apk = _write_fake_apk(tmp_path / "sample.apk")

    archive = validate_apk_zip(apk)
    archive.close()


def test_compute_sha256_is_deterministic(tmp_path: Path) -> None:
    apk = tmp_path / "sample.bin"
    apk.write_bytes(b"hello world")

    assert compute_sha256(apk) == compute_sha256(apk)
    assert len(compute_sha256(apk)) == 64


def test_register_apk_adds_entry_and_is_idempotent(tmp_path: Path) -> None:
    library_dir = tmp_path / "library"
    apk = _write_fake_apk(tmp_path / "sample.apk")

    entry = register_apk(library_dir, apk, "sample.apk", max_entries=10)
    again = register_apk(library_dir, apk, "sample.apk", max_entries=10)

    assert entry.apk_id == again.apk_id
    assert list_apks(library_dir) == [entry]
    assert get_apk_path(library_dir, entry.apk_id).is_file()


def test_register_apk_rejects_beyond_max_entries(tmp_path: Path) -> None:
    library_dir = tmp_path / "library"
    first = _write_fake_apk(tmp_path / "first.apk")
    register_apk(library_dir, first, "first.apk", max_entries=1)

    with zipfile.ZipFile(tmp_path / "second.apk", "w") as archive:
        archive.writestr("AndroidManifest.xml", b"different-content")
    second = tmp_path / "second.apk"

    with pytest.raises(ApkValidationError, match="maximum"):
        register_apk(library_dir, second, "second.apk", max_entries=1)


def test_list_apks_drops_entries_with_missing_backing_file(tmp_path: Path) -> None:
    library_dir = tmp_path / "library"
    apk = _write_fake_apk(tmp_path / "sample.apk")
    entry = register_apk(library_dir, apk, "sample.apk", max_entries=10)

    (library_dir / f"{entry.apk_id}.apk").unlink()

    assert list_apks(library_dir) == []


def test_get_apk_path_raises_for_unknown_id(tmp_path: Path) -> None:
    with pytest.raises(ApkValidationError, match="No APK"):
        get_apk_path(tmp_path / "library", "does-not-exist")
