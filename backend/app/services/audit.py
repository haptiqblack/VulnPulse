"""Audit logging helpers for tracking auth, configuration, triage, and PSA actions."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import Request

from app.database import Database, utc_now_iso
from app.utils.redact import redact_secrets

logger = logging.getLogger("vulnpulse.audit")


async def record_audit(
    db: Database,
    *,
    action: str,
    category: str = "system",
    target: str = "",
    detail: str = "",
    actor: str = "system",
    ip_address: str = "",
) -> None:
    """Persist an audit log entry with secret redaction."""
    safe_detail = redact_secrets(detail or "")[:500]
    safe_target = redact_secrets(target or "")[:180]
    now = utc_now_iso()
    try:
        async with db.connect() as conn:
            await conn.execute(
                """
                INSERT INTO audit_logs (created_at, actor, category, action, target, detail, ip_address)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now,
                    (actor or "system").strip()[:80],
                    (category or "system").strip().lower()[:40],
                    action.strip()[:80],
                    safe_target,
                    safe_detail,
                    (ip_address or "").strip()[:64],
                ),
            )
            await conn.commit()
    except Exception as exc:
        logger.warning("Failed to record audit log (%s): %s", action, exc)


async def record_audit_from_request(
    request: Request,
    *,
    action: str,
    category: str = "system",
    target: str = "",
    detail: str = "",
    actor: str | None = None,
) -> None:
    """Extract actor and client IP from a FastAPI Request and record an audit event."""
    db = getattr(request.app.state, "db", None)
    if db is None:
        return
    eff_actor = actor if actor is not None else (getattr(request.state, "user", None) or "admin")
    client_ip = request.client.host if request.client else ""
    await record_audit(
        db,
        action=action,
        category=category,
        target=target,
        detail=detail,
        actor=str(eff_actor),
        ip_address=str(client_ip),
    )


async def list_audit_logs(
    db: Database,
    *,
    category: str = "",
    q: str = "",
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    """Query paginated audit log entries filtered by category and search query."""
    clauses: list[str] = []
    params: list[Any] = []

    if category.strip():
        clauses.append("category = ?")
        params.append(category.strip().lower())
    if q.strip():
        like = f"%{q.strip()}%"
        clauses.append("(actor LIKE ? OR action LIKE ? OR target LIKE ? OR detail LIKE ? OR ip_address LIKE ?)")
        params.extend([like, like, like, like, like])

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    async with db.connect() as conn:
        cnt_cur = await conn.execute(f"SELECT COUNT(*) FROM audit_logs {where_sql}", params)
        total = int((await cnt_cur.fetchone())[0])

        rows_cur = await conn.execute(
            f"SELECT * FROM audit_logs {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        )
        items = [
            {
                "id": int(r["id"]),
                "created_at": r["created_at"],
                "actor": r["actor"],
                "category": r["category"],
                "action": r["action"],
                "target": r["target"],
                "detail": r["detail"],
                "ip_address": r["ip_address"],
            }
            for r in await rows_cur.fetchall()
        ]
    return {"items": items, "total": total, "limit": limit, "offset": offset}


async def prune_old_audit_logs(db: Database, retention_days: int = 180) -> int:
    """Remove audit entries older than retention_days."""
    cutoff = (datetime.now(timezone.utc) - timedelta(days=max(7, int(retention_days)))).isoformat()
    async with db.connect() as conn:
        cur = await conn.execute("DELETE FROM audit_logs WHERE created_at < ?", (cutoff,))
        await conn.commit()
        return int(cur.rowcount or 0)
