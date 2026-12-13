"""Alert delivery audit history endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.database import parse_json_list
from app.models import AlertHistoryOut
from app.security.rbac import require_role
from app.services.audit import record_audit_from_request
from app.services.dispatcher import retry_alert_history_entry

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("")
async def list_alert_history(
    request: Request,
    status: str = Query(default=""),
    channel_id: int | None = None,
    cve_id: str = Query(default=""),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    db = request.app.state.db
    clauses: list[str] = []
    params: list[Any] = []

    if status.strip():
        clauses.append("status = ?")
        params.append(status.strip().lower())
    if channel_id is not None:
        clauses.append("channel_id = ?")
        params.append(channel_id)
    if cve_id.strip():
        clauses.append("cve_id = ?")
        params.append(cve_id.strip().upper())

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

    async with db.connect() as conn:
        cnt_cur = await conn.execute(
            f"SELECT COUNT(*) FROM alert_history {where_sql}",
            params,
        )
        total = int((await cnt_cur.fetchone())[0])

        rows_cur = await conn.execute(
            f"SELECT * FROM alert_history {where_sql} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        )
        items = [
            AlertHistoryOut(
                id=r["id"],
                cve_id=r["cve_id"],
                stage=r["stage"],
                channel_id=r["channel_id"],
                channel_name=r["channel_name"],
                channel_type=r["channel_type"],
                rule_names=parse_json_list(r["rule_names_json"]),
                status=r["status"],
                detail=r["detail"],
                created_at=r["created_at"],
            ).model_dump()
            for r in await rows_cur.fetchall()
        ]

    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.post("/{alert_id}/retry", dependencies=[Depends(require_role("analyst"))])
async def retry_alert(alert_id: int, request: Request) -> dict[str, Any]:
    db = request.app.state.db
    http_client = request.app.state.http_client
    try:
        res = await retry_alert_history_entry(db, http_client, alert_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    await record_audit_from_request(
        request,
        action="alert.retried",
        category="alerts",
        target=f"alert:{alert_id}",
        detail=f"Retried alert #{alert_id}: {res['status']}",
    )
    return res


@router.post("/dismiss-failed", dependencies=[Depends(require_role("analyst"))])
async def dismiss_all_failed_alerts(
    request: Request,
    include_tests: bool = Query(default=True),
) -> dict[str, Any]:
    db = request.app.state.db
    where_sql = "status = 'failed'" if include_tests else "status = 'failed' AND stage != 'test'"
    async with db.connect() as conn:
        cur = await conn.execute(f"UPDATE alert_history SET status = 'dismissed' WHERE {where_sql}")
        dismissed = int(cur.rowcount or 0)
        await conn.commit()

    await record_audit_from_request(
        request,
        action="alert.dismissed_all",
        category="alerts",
        target="alert_history",
        detail=f"Dismissed {dismissed} failed alert(s).",
    )
    return {"status": "ok", "dismissed": dismissed}


@router.post("/{alert_id}/dismiss", dependencies=[Depends(require_role("analyst"))])
async def dismiss_alert(alert_id: int, request: Request) -> dict[str, Any]:
    db = request.app.state.db
    async with db.connect() as conn:
        cur = await conn.execute(
            "SELECT id, cve_id, channel_name, status FROM alert_history WHERE id = ?",
            (alert_id,),
        )
        row = await cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail=f"Alert #{alert_id} not found.")
        if row["status"] != "failed":
            raise HTTPException(status_code=400, detail="Only failed alerts can be dismissed.")
        await conn.execute("UPDATE alert_history SET status = 'dismissed' WHERE id = ?", (alert_id,))
        await conn.commit()

    await record_audit_from_request(
        request,
        action="alert.dismissed",
        category="alerts",
        target=f"alert:{alert_id}",
        detail=f"Dismissed failed alert #{alert_id} ({row['cve_id']} / {row['channel_name']}).",
    )
    return {"status": "dismissed", "alert_id": alert_id}
