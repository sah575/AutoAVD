from typing import Literal

from pydantic import BaseModel, Field


class Check(BaseModel):
    name: str
    status: Literal["pass", "warn", "fail"]
    message: str
    details: dict[str, object] = Field(default_factory=dict)


class CheckReport(BaseModel):
    healthy: bool
    checks: list[Check] = Field(default_factory=list)


class ApkLibraryEntry(BaseModel):
    """A single APK held in the local library (``settings.apk_library_dir``), so
    picking a target app is "choose from a list" instead of "remember and
    retype a path" on every run."""

    apk_id: str
    original_filename: str
    file_size: int
    sha256: str
    package_name: str | None = None
    version_name: str | None = None
    version_code: str | None = None
    uploaded_at: str
