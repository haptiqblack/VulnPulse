"""Audit logs and local WAL-safe backup management endpoints."""

from __future__ import annotations

import csv
import io
import json
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse

from app.security.rbac import require_role
from app.services.audit import list_audit_logs, record_audit_from_request
from app.services.backup import create_backup, delete_backup, list_backups, resolve_backup_path

router = APIRouter(tags=["admin"], dependencies=[Depends(require_role("admin"))])


def _csv_safe(val: Any) -> Any:
    if not isinstance(val, str) or not val:
        return val
    if val[0] in ("=", "+", "-", "@", "\t", "\r") or val.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")):
        return "'" + val
    return val


@router.get("/audit-logs")
async def get_audit_logs(
    request: Request,
    category: str = Query(default="", max_length=40),
    q: str = Query(default="", max_length=200),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    db = request.app.state.db
    return await list_audit_logs(db, category=category, q=q, limit=limit, offset=offset)


@router.get("/audit-logs/export")
async def export_audit_logs(
    request: Request,
    format: Literal["csv", "json"] = "csv",
    category: str = Query(default="", max_length=40),
    q: str = Query(default="", max_length=200),
) -> Response:
    db = request.app.state.db
    data = await list_audit_logs(db, category=category, q=q, limit=2000, offset=0)
    rows = data["items"]

    if format == "json":
        body = json.dumps({"audit_logs": rows}, indent=2)
        return Response(
            content=body,
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="vulnpulse-audit-logs.json"'},
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "created_at", "actor", "category", "action", "target", "detail", "ip_address"])
    for r in rows:
        writer.writerow(
            [
                r["id"],
                r["created_at"],
                _csv_safe(r["actor"]),
                _csv_safe(r["category"]),
                _csv_safe(r["action"]),
                _csv_safe(r["target"]),
                _csv_safe(r["detail"]),
                _csv_safe(r["ip_address"]),
            ]
        )
    await record_audit_from_request(
        request,
        action="audit.exported",
        category="system",
        target=f"audit-logs.{format}",
        detail=f"Exported {len(rows)} audit log row(s) as {format.upper()}.",
    )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="vulnpulse-audit-logs.csv"'},
    )


@router.get("/backups")
async def get_backups(request: Request) -> dict[str, Any]:
    cfg = request.app.state.config
    return {"items": list_backups(cfg.data_dir)}


@router.post("/backups", status_code=201)
async def trigger_backup(request: Request) -> dict[str, Any]:
    cfg = request.app.state.config
    db = request.app.state.db
    raw_keep = await db.get_setting("backup_retention_count", "7")
    try:
        keep_count = max(1, min(90, int(raw_keep)))
    except ValueError:
        keep_count = 7

    info = await create_backup(cfg.db_path, cfg.data_dir, keep_count=keep_count)
    await record_audit_from_request(
        request,
        action="backup.created",
        category="system",
        target=info["filename"],
        detail=f"Manual backup created ({info['size_bytes']} bytes, pruned {info['pruned']}).",
    )
    return info


@router.get("/backups/{filename}")
async def download_backup(filename: str, request: Request) -> FileResponse:
    cfg = request.app.state.config
    try:
        path = resolve_backup_path(cfg.data_dir, filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Backup file not found.")
    await record_audit_from_request(
        request,
        action="backup.downloaded",
        category="system",
        target=path.name,
        detail=f"Downloaded backup archive '{path.name}'.",
    )
    return FileResponse(
        path=str(path),
        media_type="application/zip",
        filename=path.name,
        headers={"Cache-Control": "no-store"},
    )


@router.delete("/backups/{filename}")
async def remove_backup(filename: str, request: Request) -> dict[str, str]:
    cfg = request.app.state.config
    try:
        removed = delete_backup(cfg.data_dir, filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not removed:
        raise HTTPException(status_code=404, detail="Backup file not found.")
    await record_audit_from_request(
        request,
        action="backup.deleted",
        category="system",
        target=filename,
        detail=f"Deleted backup archive {filename}.",
    )
    return {"status": "deleted"}
