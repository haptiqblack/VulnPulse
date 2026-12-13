"""WAL-safe online SQLite + custom vendor logo local backup manager."""

from __future__ import annotations

import asyncio
import os
import re
import sqlite3
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

BACKUP_FILENAME_RE = re.compile(r"^vulnpulse-backup-\d{8}-\d{6}\.zip$")


def _backups_dir(data_dir: Path) -> Path:
    return data_dir / "backups"


def _create_backup_sync(db_path: Path, data_dir: Path, keep_count: int = 7) -> dict[str, Any]:
    bdir = _backups_dir(data_dir)
    bdir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(bdir, 0o700)
    except OSError:
        pass

    dt = datetime.now(timezone.utc)
    filename = f"vulnpulse-backup-{dt.strftime('%Y%m%d-%H%M%S')}.zip"
    while (bdir / filename).exists():
        dt = dt + timedelta(seconds=1)
        filename = f"vulnpulse-backup-{dt.strftime('%Y%m%d-%H%M%S')}.zip"

    final_zip = bdir / filename
    tmp_zip = bdir / f".tmp-{filename}"

    with tempfile.TemporaryDirectory(dir=bdir, prefix=".tmp-snap-") as tmp_dir:
        snapshot_db = Path(tmp_dir) / "app.db"
        src = sqlite3.connect(str(db_path), timeout=10.0)
        dst = sqlite3.connect(str(snapshot_db))
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()

        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.write(snapshot_db, arcname="app.db")
            custom_icons = data_dir / "icons" / "custom"
            if custom_icons.is_dir():
                for item in sorted(custom_icons.iterdir()):
                    if item.is_file() and not item.is_symlink():
                        zf.write(item, arcname=f"icons/custom/{item.name}")
            avatars_dir = data_dir / "avatars"
            if avatars_dir.is_dir():
                for item in sorted(avatars_dir.iterdir()):
                    if item.is_file() and not item.is_symlink():
                        zf.write(item, arcname=f"avatars/{item.name}")

    os.replace(tmp_zip, final_zip)
    try:
        os.chmod(final_zip, 0o600)
    except OSError:
        pass

    # Retention pruning (keep newest keep_count valid backups)
    keep = max(1, int(keep_count))
    existing = sorted(
        [p for p in bdir.iterdir() if p.is_file() and BACKUP_FILENAME_RE.match(p.name)],
        key=lambda p: p.name,
        reverse=True,
    )
    pruned = 0
    for old_file in existing[keep:]:
        try:
            old_file.unlink()
            pruned += 1
        except OSError:
            pass

    st = final_zip.stat()
    return {
        "filename": filename,
        "size_bytes": int(st.st_size),
        "created_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).replace(microsecond=0).isoformat(),
        "pruned": pruned,
    }


async def create_backup(db_path: Path, data_dir: Path, keep_count: int = 7) -> dict[str, Any]:
    """Create a WAL-safe zip snapshot of app.db and custom icons without secret.key."""
    return await asyncio.to_thread(_create_backup_sync, db_path, data_dir, keep_count)


def list_backups(data_dir: Path) -> list[dict[str, Any]]:
    """Return newest-first metadata for local backup archives."""
    bdir = _backups_dir(data_dir)
    if not bdir.is_dir():
        return []
    files = sorted(
        [p for p in bdir.iterdir() if p.is_file() and BACKUP_FILENAME_RE.match(p.name)],
        key=lambda p: p.name,
        reverse=True,
    )
    out: list[dict[str, Any]] = []
    for p in files:
        st = p.stat()
        out.append(
            {
                "filename": p.name,
                "size_bytes": int(st.st_size),
                "created_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).replace(microsecond=0).isoformat(),
            }
        )
    return out


def resolve_backup_path(data_dir: Path, filename: str) -> Path:
    """Validate backup filename strictly and resolve inside /data/backups."""
    clean = (filename or "").strip()
    if not BACKUP_FILENAME_RE.match(clean):
        raise ValueError("Invalid backup filename.")
    bdir = _backups_dir(data_dir).resolve()
    target = (bdir / clean).resolve()
    if target.parent != bdir:
        raise ValueError("Invalid backup path.")
    return target


def delete_backup(data_dir: Path, filename: str) -> bool:
    """Delete a validated local backup archive."""
    target = resolve_backup_path(data_dir, filename)
    if not target.is_file():
        return False
    target.unlink()
    return True
