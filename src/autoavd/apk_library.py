import hashlib
import json
import shutil
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from autoavd.errors import ApkValidationError
from autoavd.models import ApkLibraryEntry

_INDEX_FILENAME = "index.json"

MAX_APK_SIZE_BYTES = 750 * 1024 * 1024
MAX_ZIP_ENTRIES = 20_000
MAX_TOTAL_UNCOMPRESSED_BYTES = 3 * 1024 * 1024 * 1024
MAX_COMPRESSION_RATIO = 100


def _index_path(library_dir: Path) -> Path:
    return library_dir / _INDEX_FILENAME


def _apk_path(library_dir: Path, apk_id: str) -> Path:
    return library_dir / f"{apk_id}.apk"


def _load_index(library_dir: Path) -> dict[str, ApkLibraryEntry]:
    index_file = _index_path(library_dir)
    if not index_file.is_file():
        return {}
    payload = json.loads(index_file.read_text(encoding="utf-8"))
    return {apk_id: ApkLibraryEntry.model_validate(entry) for apk_id, entry in payload.items()}


def _save_index(library_dir: Path, index: dict[str, ApkLibraryEntry]) -> None:
    library_dir.mkdir(parents=True, exist_ok=True)
    payload = {apk_id: entry.model_dump() for apk_id, entry in index.items()}
    _index_path(library_dir).write_text(json.dumps(payload, indent=2), encoding="utf-8")


def list_apks(library_dir: Path) -> list[ApkLibraryEntry]:
    """Entries with a missing backing file are dropped rather than surfaced - a
    partially-cleaned-up library (file removed by hand outside this tool)
    shouldn't offer a select/install action that would just fail."""
    index = _load_index(library_dir)
    entries = [
        entry for apk_id, entry in index.items() if _apk_path(library_dir, apk_id).is_file()
    ]
    return sorted(entries, key=lambda entry: entry.uploaded_at, reverse=True)


def get_apk_path(library_dir: Path, apk_id: str) -> Path:
    index = _load_index(library_dir)
    if apk_id not in index:
        raise ApkValidationError(f"No APK with id '{apk_id}' in the library.")
    path = _apk_path(library_dir, apk_id)
    if not path.is_file():
        raise ApkValidationError(f"APK '{apk_id}' is indexed but its file is missing: {path}")
    return path


def register_apk(
    library_dir: Path,
    source_path: Path,
    original_filename: str,
    *,
    max_entries: int,
) -> ApkLibraryEntry:
    """Validate, hash, and store an APK. Re-registering the same file (matched
    by sha256) is idempotent and returns the existing entry rather than
    creating a duplicate.
    """
    archive = validate_apk_zip(source_path)
    archive.close()

    sha256 = compute_sha256(source_path)
    apk_id = sha256[:16]

    index = _load_index(library_dir)
    if apk_id in index:
        return index[apk_id]
    if len(index) >= max_entries:
        raise ApkValidationError(
            f"APK library already holds the maximum of {max_entries} entries - "
            "remove one before adding another."
        )

    dest_path = _apk_path(library_dir, apk_id)
    library_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source_path, dest_path)

    package_name, version_name, version_code = _try_extract_manifest_facts(dest_path)

    entry = ApkLibraryEntry(
        apk_id=apk_id,
        original_filename=original_filename,
        file_size=dest_path.stat().st_size,
        sha256=sha256,
        package_name=package_name,
        version_name=version_name,
        version_code=version_code,
        uploaded_at=datetime.now(UTC).isoformat(),
    )
    index[apk_id] = entry
    _save_index(library_dir, index)
    return entry


def _try_extract_manifest_facts(
    apk_path: Path,
) -> tuple[str | None, str | None, str | None]:
    """Best-effort package/version detection via androguard (the ``mobile``
    extra) - a malformed/unusual manifest, or androguard not being installed
    at all, still leaves the APK registered (just without those fields) rather
    than blocking registration entirely."""
    try:
        from androguard.core.apk import APK
    except ImportError:
        return None, None, None
    try:
        apk = APK(str(apk_path))
        return apk.get_package(), apk.get_androidversion_name(), apk.get_androidversion_code()
    except Exception:  # nosec B110 - see docstring: metadata extraction is best-effort.
        return None, None, None


def validate_apk_zip(path: Path) -> zipfile.ZipFile:
    if not path.is_file():
        raise ApkValidationError(f"APK file does not exist: {path}")

    file_size = path.stat().st_size
    if file_size > MAX_APK_SIZE_BYTES:
        raise ApkValidationError(
            f"APK file size {file_size} bytes exceeds the maximum of "
            f"{MAX_APK_SIZE_BYTES} bytes: {path}"
        )

    try:
        archive = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        raise ApkValidationError(f"File is not a valid ZIP/APK archive: {path}") from exc

    infolist = archive.infolist()
    if len(infolist) > MAX_ZIP_ENTRIES:
        archive.close()
        raise ApkValidationError(
            f"APK contains {len(infolist)} ZIP entries, exceeding the maximum of "
            f"{MAX_ZIP_ENTRIES}: {path}"
        )

    total_uncompressed = 0
    for info in infolist:
        _reject_path_traversal(info.filename)
        total_uncompressed += info.file_size
        if info.compress_size > 0 and info.file_size / info.compress_size > MAX_COMPRESSION_RATIO:
            archive.close()
            raise ApkValidationError(
                f"ZIP entry '{info.filename}' has a compression ratio above the "
                f"maximum of {MAX_COMPRESSION_RATIO}: {path}"
            )

    if total_uncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES:
        archive.close()
        raise ApkValidationError(
            f"APK's total uncompressed size {total_uncompressed} bytes exceeds the "
            f"maximum of {MAX_TOTAL_UNCOMPRESSED_BYTES} bytes: {path}"
        )

    return archive


def _reject_path_traversal(filename: str) -> None:
    normalized = filename.replace("\\", "/")
    if normalized.startswith("/") or ":" in normalized or ".." in normalized.split("/"):
        raise ApkValidationError(f"ZIP entry has an unsafe path: {filename}")


def compute_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
