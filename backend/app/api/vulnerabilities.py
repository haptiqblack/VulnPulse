"""Vulnerability browsing, triage, and first-run KEV seed endpoints."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.database import parse_json_list, utc_now_iso
from app.security.rbac import require_role
from app.models import (
    BaselineBacklogRequest,
    BlogMentionOut,
    PsaCompanyTicketsRequest,
    PsaLinkTicketRequest,
    PsaManualTicketCreate,
    PsaTicketLinkOut,
    VulnerabilityListResponse,
    VulnerabilityOut,
    VulnerabilityStatusUpdate,
)
from app.pollers.cisa_kev import poll_cisa_kev
from app.services.audit import record_audit_from_request
from app.services.blog_mentions import get_blog_mentions_map, get_cve_blog_source_counts
from app.services.ninjaone import match_cve_to_ninjaone_orgs
from app.services.psa_sync import (
    create_company_psa_tickets_for_cve,
    create_manual_psa_ticket,
    get_ticket_links_map,
    link_existing_psa_ticket,
    sync_psa_tickets_to_vulnpulse,
    sync_vuln_status_to_psa,
    unlink_psa_ticket,
)

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])


def _row_to_vuln(
    row: Any,
    psa_tickets: list[PsaTicketLinkOut] | None = None,
    blog_info: dict[str, Any] | None = None,
) -> VulnerabilityOut:
    b_info = blog_info or {}
    return VulnerabilityOut(
        cve_id=row["cve_id"],
        title=row["title"],
        description=row["description"],
        vendor=row["vendor"],
        product=row["product"],
        cpe_matches=parse_json_list(row["cpe_matches_json"]),
        cvss_score=row["cvss_score"],
        cvss_vector=row["cvss_vector"],
        severity=row["severity"],
        epss_score=row["epss_score"],
        epss_percentile=row["epss_percentile"],
        epss_updated_at=row["epss_updated_at"],
        is_kev=bool(row["is_kev"]),
        kev_date_added=row["kev_date_added"],
        kev_due_date=row["kev_due_date"],
        kev_required_action=row["kev_required_action"],
        kev_known_ransomware=row["kev_known_ransomware"],
        source=row["source"],
        references=parse_json_list(row["references_json"]),
        published_at=row["published_at"],
        last_modified_at=row["last_modified_at"],
        matched_rules=parse_json_list(row["matched_rules_json"]),
        psa_tickets=psa_tickets or [],
        blog_mention_count=int(b_info.get("mention_count", 0)),
        blog_source_count=int(b_info.get("source_count", 0)),
        blog_mentions=list(b_info.get("mentions", [])),
        status=row["status"],
        triaged_by=row["triaged_by"] if "triaged_by" in row.keys() else "",
        triaged_at=row["triaged_at"] if "triaged_at" in row.keys() else None,
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


@router.get("", response_model=VulnerabilityListResponse)
async def list_vulnerabilities(
    request: Request,
    q: str = Query(default="", max_length=200),
    kev_only: bool = False,
    matched_only: bool = False,
    ransomware_only: bool = False,
    min_cvss: float | None = Query(default=None, ge=0.0, le=10.0),
    min_epss: float | None = Query(default=None, ge=0.0, le=1.0),
    min_blog_mentions: int | None = Query(default=None, ge=1),
    severity: str = Query(default=""),
    status: str = Query(default=""),
    psa: str = Query(default=""),
    sort: str = Query(default="recent"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> VulnerabilityListResponse:
    db = request.app.state.db
    clauses: list[str] = []
    params: list[Any] = []

    if q.strip():
        like = f"%{q.strip()}%"
        clauses.append(
            "(cve_id LIKE ? OR title LIKE ? OR description LIKE ? OR vendor LIKE ? OR product LIKE ?)"
        )
        params.extend([like, like, like, like, like])

    if kev_only:
        clauses.append("is_kev = 1")
    if matched_only:
        clauses.append("matched_rules_json != '[]'")
    if ransomware_only:
        clauses.append("LOWER(COALESCE(kev_known_ransomware, '')) = 'known'")
    if min_cvss is not None:
        clauses.append("COALESCE(cvss_score, -1) >= ?")
        params.append(float(min_cvss))
    if min_epss is not None:
        clauses.append("COALESCE(epss_score, -1) >= ?")
        params.append(float(min_epss))
    if severity.strip():
        clauses.append("UPPER(severity) = ?")
        params.append(severity.strip().upper())
    if status.strip():
        clauses.append("status = ?")
        params.append(status.strip().lower())
    psa_norm = psa.strip().lower()
    if psa_norm == "linked":
        clauses.append("EXISTS (SELECT 1 FROM psa_ticket_links p WHERE p.cve_id = vulnerabilities.cve_id)")
    elif psa_norm == "open_ticket":
        clauses.append("EXISTS (SELECT 1 FROM psa_ticket_links p WHERE p.cve_id = vulnerabilities.cve_id AND p.remote_closed = 0)")
    elif psa_norm == "unlinked":
        clauses.append("NOT EXISTS (SELECT 1 FROM psa_ticket_links p WHERE p.cve_id = vulnerabilities.cve_id)")

    source_counts: dict[str, int] = {}
    if min_blog_mentions is not None or sort == "trending":
        source_counts = await get_cve_blog_source_counts(db)
        if min_blog_mentions is not None:
            eligible = sorted([cid for cid, cnt in source_counts.items() if cnt >= min_blog_mentions])
            if not eligible:
                return VulnerabilityListResponse(items=[], total=0, limit=limit, offset=offset)
            placeholders = ",".join("?" for _ in eligible)
            clauses.append(f"cve_id IN ({placeholders})")
            params.extend(eligible)

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

    order_map = {
        "recent": "COALESCE(last_modified_at, published_at, updated_at) DESC",
        "cvss": "COALESCE(cvss_score, -1) DESC, is_kev DESC",
        "epss": "COALESCE(epss_score, -1) DESC, COALESCE(cvss_score, -1) DESC",
        "kev_due": "is_kev DESC, COALESCE(kev_due_date, '9999-12-31') ASC",
    }
    order_sql = order_map.get(sort, order_map["recent"])

    async with db.connect() as conn:
        if sort == "trending":
            all_cur = await conn.execute(
                f"SELECT * FROM vulnerabilities {where_sql} ORDER BY {order_sql}",
                params,
            )
            all_rows = list(await all_cur.fetchall())
            all_rows.sort(
                key=lambda r: (
                    source_counts.get(r["cve_id"], 0),
                    int(r["is_kev"]),
                    float(r["cvss_score"] if r["cvss_score"] is not None else -1.0),
                    str(r["last_modified_at"] or r["published_at"] or r["updated_at"] or ""),
                ),
                reverse=True,
            )
            total = len(all_rows)
            rows = all_rows[offset : offset + limit]
        else:
            cnt_cur = await conn.execute(
                f"SELECT COUNT(*) FROM vulnerabilities {where_sql}",
                params,
            )
            total = int((await cnt_cur.fetchone())[0])

            rows_cur = await conn.execute(
                f"SELECT * FROM vulnerabilities {where_sql} ORDER BY {order_sql} LIMIT ? OFFSET ?",
                [*params, limit, offset],
            )
            rows = await rows_cur.fetchall()

    cve_ids = [r["cve_id"] for r in rows]
    links_map = await get_ticket_links_map(db, cve_ids)
    mentions_map = await get_blog_mentions_map(db, cve_ids, max_per_cve=3)
    items = [
        _row_to_vuln(r, links_map.get(r["cve_id"], []), mentions_map.get(r["cve_id"]))
        for r in rows
    ]

    return VulnerabilityListResponse(items=items, total=total, limit=limit, offset=offset)


@router.post("/seed-kev", dependencies=[Depends(require_role("admin"))])
async def seed_existing_kevs(request: Request) -> dict[str, Any]:
    db = request.app.state.db
    client = request.app.state.http_client
    result = await poll_cisa_kev(db, client, seed_mode=True, force=True)
    return result


@router.post("/baseline", dependencies=[Depends(require_role("analyst"))])
async def baseline_historical_backlog(body: BaselineBacklogRequest, request: Request) -> dict[str, Any]:
    """Preview or archive older watchlist CVEs without touching ConnectWise tickets."""
    db = request.app.state.db
    if body.before_date:
        try:
            cutoff_dt = datetime.strptime(body.before_date.strip(), "%Y-%m-%d")
            cutoff_str = cutoff_dt.strftime("%Y-%m-%d")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="before_date must be YYYY-MM-DD.") from exc
    else:
        days = int(body.older_than_days or 30)
        cutoff_str = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")

    statuses = ("open", "acknowledged") if body.include_acknowledged else ("open",)
    status_placeholders = ",".join("?" for _ in statuses)
    clauses = [
        "matched_rules_json != '[]'",
        f"status IN ({status_placeholders})",
        "COALESCE(NULLIF(kev_date_added, ''), NULLIF(substr(published_at, 1, 10), ''), substr(created_at, 1, 10)) < ?",
    ]
    params: list[Any] = [*statuses, cutoff_str]

    if body.only_unticketed:
        clauses.append(
            "NOT EXISTS (SELECT 1 FROM psa_ticket_links p WHERE p.cve_id = vulnerabilities.cve_id AND p.remote_closed = 0)"
        )

    where_sql = " AND ".join(clauses)
    async with db.connect() as conn:
        cnt_cur = await conn.execute(f"SELECT COUNT(*) FROM vulnerabilities WHERE {where_sql}", params)
        count = int((await cnt_cur.fetchone())[0] or 0)
        if body.dry_run:
            return {
                "status": "preview",
                "cutoff_date": cutoff_str,
                "count": count,
                "target_status": body.target_status,
            }

        now = utc_now_iso()
        await conn.execute(
            f"UPDATE vulnerabilities SET status = ?, updated_at = ? WHERE {where_sql}",
            [body.target_status, now, *params],
        )
        await conn.commit()

    await record_audit_from_request(
        request,
        action="vuln.baseline_backlog",
        category="triage",
        target="watchlist_backlog",
        detail=f"Marked {count} watchlist CVE(s) prior to {cutoff_str} as '{body.target_status}' (ConnectWise untouched).",
    )
    return {
        "status": "ok",
        "cutoff_date": cutoff_str,
        "updated": count,
        "target_status": body.target_status,
    }


@router.get("/{cve_id}")
async def get_vulnerability(cve_id: str, request: Request) -> dict[str, Any]:
    db = request.app.state.db
    cid = cve_id.strip().upper()
    async with db.connect() as conn:
        cur = await conn.execute("SELECT * FROM vulnerabilities WHERE cve_id = ?", (cid,))
        row = await cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail=f"Vulnerability {cid} not found.")

        hist_cur = await conn.execute(
            "SELECT * FROM alert_history WHERE cve_id = ? ORDER BY created_at DESC LIMIT 50",
            (cid,),
        )
        history = [
            {
                "id": h["id"],
                "stage": h["stage"],
                "channel_name": h["channel_name"],
                "channel_type": h["channel_type"],
                "status": h["status"],
                "detail": h["detail"],
                "created_at": h["created_at"],
            }
            for h in await hist_cur.fetchall()
        ]

    links_map = await get_ticket_links_map(db, [cid])
    mentions_map = await get_blog_mentions_map(db, [cid], max_per_cve=12)
    vuln = _row_to_vuln(row, links_map.get(cid, []), mentions_map.get(cid)).model_dump()
    vuln["alert_history"] = history
    return vuln


@router.patch("/{cve_id}/status", response_model=VulnerabilityOut, dependencies=[Depends(require_role("analyst"))])
async def update_vulnerability_status(
    cve_id: str,
    body: VulnerabilityStatusUpdate,
    request: Request,
) -> VulnerabilityOut:
    db = request.app.state.db
    cid = cve_id.strip().upper()
    now = utc_now_iso()
    actor = str(getattr(request.state, "user", None) or "admin")
    actor_display = str(getattr(request.state, "display_name", None) or actor)
    async with db.connect() as conn:
        cur = await conn.execute(
            "UPDATE vulnerabilities SET status = ?, triaged_by = ?, triaged_at = ?, updated_at = ? WHERE cve_id = ?",
            (body.status, actor, now, now, cid),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail=f"Vulnerability {cid} not found.")
        await conn.commit()

        sel = await conn.execute("SELECT * FROM vulnerabilities WHERE cve_id = ?", (cid,))
        row = await sel.fetchone()

    await sync_vuln_status_to_psa(
        db,
        request.app.state.http_client,
        cid,
        body.status,
        reason=body.reason,
        actor=actor_display,
    )
    reason_note = f" ({body.reason.strip()})" if body.reason and body.reason.strip() else ""
    await record_audit_from_request(
        request,
        action="vuln.status_changed",
        category="triage",
        target=cid,
        detail=f"Marked {cid} as {body.status}{reason_note}.",
    )
    links_map = await get_ticket_links_map(db, [cid])
    mentions_map = await get_blog_mentions_map(db, [cid], max_per_cve=12)
    return _row_to_vuln(row, links_map.get(cid, []), mentions_map.get(cid))


@router.post("/{cve_id}/psa/sync", dependencies=[Depends(require_role("analyst"))])
async def sync_vulnerability_psa(cve_id: str, request: Request) -> dict[str, Any]:
    db = request.app.state.db
    client = request.app.state.http_client
    cid = cve_id.strip().upper()
    async with db.connect() as conn:
        cur = await conn.execute("SELECT 1 FROM vulnerabilities WHERE cve_id = ?", (cid,))
        if not await cur.fetchone():
            raise HTTPException(status_code=404, detail=f"Vulnerability {cid} not found.")
    sync_res = await sync_psa_tickets_to_vulnpulse(db, client, cve_id=cid, force=True)
    vuln_detail = await get_vulnerability(cid, request)
    return {"sync": sync_res, "vulnerability": vuln_detail}


@router.post("/{cve_id}/psa/ticket", dependencies=[Depends(require_role("analyst"))])
async def create_vulnerability_psa_ticket(
    cve_id: str,
    request: Request,
    channel_id: int | None = Query(default=None),
    body: PsaManualTicketCreate | None = None,
) -> dict[str, Any]:
    db = request.app.state.db
    client = request.app.state.http_client
    cid = cve_id.strip().upper()
    eff_channel_id = body.channel_id if (body and body.channel_id is not None) else channel_id
    overrides: dict[str, str] = {}
    if body:
        for key in ("type_name", "subtype_name", "item_name", "priority_name", "initial_internal_note", "company_identifier", "company_name"):
            val = getattr(body, key)
            if val is not None:
                overrides[key] = val
    try:
        outcomes = await create_manual_psa_ticket(
            db,
            client,
            cid,
            channel_id=eff_channel_id,
            overrides=overrides or None,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await record_audit_from_request(
        request,
        action="psa.ticket_created",
        category="psa",
        target=cid,
        detail=f"Triggered ConnectWise ticket creation for {cid}.",
    )
    vuln_detail = await get_vulnerability(cid, request)
    return {"outcomes": outcomes, "vulnerability": vuln_detail}


@router.post("/{cve_id}/psa/link", dependencies=[Depends(require_role("analyst"))])
async def link_vulnerability_psa_ticket(
    cve_id: str,
    body: PsaLinkTicketRequest,
    request: Request,
) -> dict[str, Any]:
    db = request.app.state.db
    client = request.app.state.http_client
    cid = cve_id.strip().upper()
    try:
        link_res = await link_existing_psa_ticket(db, client, cid, body.ticket_id, channel_id=body.channel_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await record_audit_from_request(
        request,
        action="psa.ticket_linked",
        category="psa",
        target=cid,
        detail=f"Linked ConnectWise ticket #{body.ticket_id} to {cid}.",
    )
    vuln_detail = await get_vulnerability(cid, request)
    return {"link": link_res, "vulnerability": vuln_detail}


@router.delete("/{cve_id}/psa/link/{channel_id}/{ticket_id}", dependencies=[Depends(require_role("analyst"))])
async def unlink_vulnerability_psa_ticket(
    cve_id: str,
    channel_id: int,
    ticket_id: int,
    request: Request,
) -> dict[str, Any]:
    db = request.app.state.db
    cid = cve_id.strip().upper()
    removed = await unlink_psa_ticket(db, cid, channel_id, ticket_id)
    if not removed:
        raise HTTPException(status_code=404, detail=f"PSA link for {cid} ticket #{ticket_id} not found.")
    await record_audit_from_request(
        request,
        action="psa.ticket_unlinked",
        category="psa",
        target=cid,
        detail=f"Unlinked ConnectWise ticket #{ticket_id} from {cid}.",
    )
    vuln_detail = await get_vulnerability(cid, request)
    return {"status": "unlinked", "vulnerability": vuln_detail}


@router.get("/{cve_id}/ninjaone")
async def get_vulnerability_ninjaone_exposure(cve_id: str, request: Request) -> dict[str, Any]:
    db = request.app.state.db
    cid = cve_id.strip().upper()
    enabled = (await db.get_setting("ninjaone_enabled", "false")).lower() == "true"
    last_sync_at = await db.get_setting("ninjaone_last_sync_at", "")
    if not enabled:
        return {"enabled": False, "last_sync_at": last_sync_at, "affected_orgs": [], "total_affected_devices": 0}

    async with db.connect() as conn:
        cur = await conn.execute("SELECT * FROM vulnerabilities WHERE cve_id = ?", (cid,))
        row = await cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail=f"Vulnerability {cid} not found.")

    orgs = await match_cve_to_ninjaone_orgs(db, dict(row))
    return {
        "enabled": True,
        "last_sync_at": last_sync_at,
        "affected_orgs": orgs,
        "total_affected_devices": sum(int(o.get("affected_device_count") or 0) for o in orgs),
    }


@router.post("/{cve_id}/psa/company-tickets", dependencies=[Depends(require_role("analyst"))])
async def create_vulnerability_company_psa_tickets(
    cve_id: str,
    request: Request,
    body: PsaCompanyTicketsRequest | None = None,
) -> dict[str, Any]:
    db = request.app.state.db
    client = request.app.state.http_client
    cid = cve_id.strip().upper()
    overrides: dict[str, str] = {}
    if body:
        for key in ("type_name", "subtype_name", "item_name", "priority_name"):
            val = getattr(body, key)
            if val is not None:
                overrides[key] = val

    try:
        outcomes = await create_company_psa_tickets_for_cve(
            db,
            client,
            cid,
            channel_id=body.channel_id if body else None,
            target_org_ids=body.org_ids if body else None,
            overrides=overrides or None,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    await record_audit_from_request(
        request,
        action="psa.company_tickets_created",
        category="psa",
        target=cid,
        detail=f"Triggered per-company ConnectWise ticket creation for {cid} ({len(outcomes)} org(s) evaluated).",
    )
    vuln_detail = await get_vulnerability(cid, request)
    return {"outcomes": outcomes, "vulnerability": vuln_detail}
