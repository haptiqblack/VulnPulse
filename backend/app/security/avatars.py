"""Safe local user avatar storage validated by image magic bytes (no SVG)."""

from __future__ import annotations

import os
from pathlib import Path

MAX_AVATAR_BYTES = 1_048_576  # 1 MB

_EXT_MIME: dict[str, str] = {
    "png": "image/png",
    "jpg": "image/jpeg",
    "webp": "image/webp",
}


def detect_avatar_type(raw: bytes) -> tuple[str, str]:
    """Validate PNG/JPEG/WebP magic bytes and size cap; return (ext, mime)."""
    if not raw:
        raise ValueError("Avatar image cannot be empty.")
    if len(raw) > MAX_AVATAR_BYTES:
        raise ValueError("Avatar image exceeds 1 MB limit.")

    head_low = raw[:256].lstrip().lower()
    if head_low.startswith(b"<svg") or b"<svg" in head_low:
        raise ValueError("SVG avatars are not supported; upload PNG, JPEG, or WebP.")

    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png", "image/png"
    if raw.startswith(b"\xff\xd8\xff"):
        return "jpg", "image/jpeg"
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "webp", "image/webp"

    raise ValueError("Unsupported avatar image format; upload PNG, JPEG, or WebP.")


def _avatars_dir(data_dir: Path) -> Path:
    return Path(data_dir) / "avatars"


def delete_user_avatar(data_dir: Path, user_id: int) -> bool:
    """Delete any saved avatar file for `user_id`."""
    uid = int(user_id)
    if uid <= 0:
        return False
    adir = _avatars_dir(data_dir)
    if not adir.is_dir():
        return False
    removed = False
    for ext in _EXT_MIME:
        target = adir / f"user_{uid}.{ext}"
        if target.is_file() and not target.is_symlink():
            try:
                target.unlink()
                removed = True
            except OSError:
                pass
    return removed


def save_user_avatar(data_dir: Path, user_id: int, raw: bytes) -> tuple[str, str, str]:
    """Validate and save avatar for `user_id`; returns (ext, mime, version)."""
    uid = int(user_id)
    if uid <= 0:
        raise ValueError("Invalid user ID.")
    ext, mime = detect_avatar_type(raw)
    adir = _avatars_dir(data_dir)
    adir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(adir, 0o700)
    except OSError:
        pass

    delete_user_avatar(data_dir, uid)
    target = adir / f"user_{uid}.{ext}"
    tmp_path = adir / f".tmp_user_{uid}.{ext}"
    tmp_path.write_bytes(raw)
    os.replace(tmp_path, target)
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass

    version = str(target.stat().st_mtime_ns)
    return ext, mime, version


def read_user_avatar(data_dir: Path, user_id: int, ext: str) -> tuple[bytes, str] | None:
    """Read validated avatar bytes and MIME type for `user_id`."""
    uid = int(user_id)
    clean_ext = (ext or "").strip().lower()
    if uid <= 0 or clean_ext not in _EXT_MIME:
        return None
    target = _avatars_dir(data_dir) / f"user_{uid}.{clean_ext}"
    if not target.is_file() or target.is_symlink():
        return None
    try:
        return target.read_bytes(), _EXT_MIME[clean_ext]
    except OSError:
        return None
