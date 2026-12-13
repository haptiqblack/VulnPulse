"""NinjaOne RMM integration configuration, inventory sync, and ConnectWise company mapping APIs."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request

from app.models import NinjaOneConfigUpdate, NinjaOneOrgMapUpdate
from app.notifiers import decrypt_channel_config
from app.notifiers.connectwise import ConnectWiseNotifier
from app.security.rbac import require_role
from app.services.audit import record_audit_from_request
from app.services.ninjaone import (
    SECRET_MASK,
    _normalize_base_url,
    get_ninjaone_config,
    save_ninjaone_config,
    sync_ninjaone_inventory,
    test_ninjaone_connection,
)
from app.utils.net_guard import BlockedDestinationError, assert_safe_url
from app.utils.redact import redact_secrets

router = APIRouter(
    prefix="/integrations/ninjaone",
    tags=["ninjaone"],
    dependencies=[Depends(require_role("admin"))],
)


@router.get("")
async def read_ninjaone_config(request: Request) -> dict[str, Any]:
    return await get_ninjaone_config(request.app.state.db, include_secret=False)


@router.put("")
async def update_ninjaone_config(body: NinjaOneConfigUpdate, request: Request) -> dict[str, Any]:
    try:
        await assert_safe_url(body.base_url.strip())
    except BlockedDestinationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        saved = await save_ninjaone_config(request.app.state.db, body.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await record_audit_from_request(
        request,
        action="integration.ninjaone_updated",
        category="config",
        target="NinjaOne",
        detail=f"Updated NinjaOne settings (enabled={saved['enabled']}, per_company_tickets={saved['per_company_tickets']}).",
    )
    return saved


@router.post("/test")
async def test_ninjaone(request: Request, body: NinjaOneConfigUpdate | None = None) -> dict[str, Any]:
    db = request.app.state.db
    client = request.app.state.http_client
    cfg = await get_ninjaone_config(db, include_secret=True)
    if body:
        new_url = _normalize_base_url(body.base_url)
        existing_url = _normalize_base_url(cfg["base_url"])
        raw_secret = body.client_secret.strip() if body.client_secret is not None else ""
        fresh_secret = bool(raw_secret and raw_secret != SECRET_MASK)
        if cfg["client_secret"] and new_url != existing_url and not fresh_secret:
            raise HTTPException(
                status_code=400,
                detail="Changing NinjaOne Base URL requires re-entering Client Secret.",
            )
        cfg["base_url"] = new_url
        cfg["client_id"] = body.client_id.strip()
        if body.client_secret is not None and raw_secret != SECRET_MASK:
            cfg["client_secret"] = raw_secret

    try:
        await assert_safe_url(cfg["base_url"])
    except BlockedDestinationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    ok, detail, org_count = await test_ninjaone_connection(client, cfg)
    return {"ok": ok, "detail": detail, "org_count": org_count}


@router.post("/sync")
async def trigger_ninjaone_sync(request: Request) -> dict[str, Any]:
    db = request.app.state.db
    client = request.app.state.http_client
    try:
        result = await sync_ninjaone_inventory(db, client)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"NinjaOne sync failed: {redact_secrets(str(exc))}") from exc

    await record_audit_from_request(
        request,
        action="integration.ninjaone_synced",
        category="sync",
        target="NinjaOne",
        detail=f"Synced {result['orgs']} org(s), {result['total_devices']} device(s), {result['software_aggregates']} software aggregate(s).",
    )
    return result


@router.get("/orgs")
async def list_ninjaone_orgs(request: Request) -> dict[str, Any]:
    db = request.app.state.db
    async with db.connect() as conn:
        cur = await conn.execute(
            """
            SELECT o.*, COALESCE(COUNT(a.software_name), 0) AS software_count
            FROM ninjaone_orgs o
            LEFT JOIN ninjaone_software_agg a ON a.org_id = o.org_id
            GROUP BY o.org_id
            ORDER BY o.is_internal DESC, o.device_count DESC, o.org_name ASC
            """
        )
        items = [
            {
                "org_id": int(r["org_id"]),
                "org_name": r["org_name"],
                "device_count": int(r["device_count"] or 0),
                "cw_company_id": int(r["cw_company_id"]) if r["cw_company_id"] is not None else None,
                "cw_company_identifier": r["cw_company_identifier"] or "",
                "is_internal": bool(r["is_internal"]),
                "software_count": int(r["software_count"] or 0),
                "updated_at": r["updated_at"],
            }
            for r in await cur.fetchall()
        ]
    return {"items": items}


@router.put("/orgs/{org_id}")
async def update_ninjaone_org_mapping(
    org_id: int,
    body: NinjaOneOrgMapUpdate,
    request: Request,
) -> dict[str, Any]:
    db = request.app.state.db
    cw_id = int(body.cw_company_id) if body.cw_company_id is not None else None
    comp_id = body.cw_company_identifier.strip()
    is_int = 1 if body.is_internal else 0
    async with db.connect() as conn:
        if cw_id is not None:
            cw_cur = await conn.execute(
                "SELECT cw_company_id, identifier FROM cw_companies WHERE cw_company_id = ?",
                (cw_id,),
            )
            cw_row = await cw_cur.fetchone()
            if cw_row:
                comp_id = str(cw_row["identifier"]).strip()
        elif comp_id:
            cw_cur = await conn.execute(
                "SELECT cw_company_id, identifier FROM cw_companies WHERE LOWER(identifier) = LOWER(?) LIMIT 1",
                (comp_id,),
            )
            cw_row = await cw_cur.fetchone()
            if cw_row:
                cw_id = int(cw_row["cw_company_id"])
                comp_id = str(cw_row["identifier"]).strip()

        cur = await conn.execute(
            """
            UPDATE ninjaone_orgs
            SET cw_company_id = ?, cw_company_identifier = ?, is_internal = ?
            WHERE org_id = ?
            """,
            (cw_id, comp_id, is_int, int(org_id)),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail=f"NinjaOne organization #{org_id} not found.")
        await conn.commit()
        sel = await conn.execute("SELECT * FROM ninjaone_orgs WHERE org_id = ?", (int(org_id),))
        row = await sel.fetchone()

    await record_audit_from_request(
        request,
        action="integration.ninjaone_org_mapped",
        category="config",
        target=row["org_name"],
        detail=f"Mapped '{row['org_name']}' -> '{comp_id}' (internal={bool(is_int)}).",
    )
    return {
        "org_id": int(row["org_id"]),
        "org_name": row["org_name"],
        "device_count": int(row["device_count"] or 0),
        "cw_company_id": int(row["cw_company_id"]) if row["cw_company_id"] is not None else None,
        "cw_company_identifier": row["cw_company_identifier"] or "",
        "is_internal": bool(row["is_internal"]),
        "updated_at": row["updated_at"],
    }


@router.post("/orgs/auto-map")
async def auto_map_ninjaone_orgs_to_connectwise(request: Request) -> dict[str, Any]:
    db = request.app.state.db
    client = request.app.state.http_client

    async with db.connect() as conn:
        ch_cur = await conn.execute(
            "SELECT * FROM notification_channels WHERE channel_type = 'connectwise' AND enabled = 1 ORDER BY id ASC LIMIT 1"
        )
        ch = await ch_cur.fetchone()
        if not ch:
            raise HTTPException(status_code=400, detail="Enable and save ConnectWise PSA first before auto-mapping companies.")
        org_cur = await conn.execute("SELECT org_id, org_name, cw_company_identifier FROM ninjaone_orgs")
        orgs = [dict(r) for r in await org_cur.fetchall()]

    cfg = decrypt_channel_config(db.secret_box, "connectwise", ch["config_json"])
    notifier = ConnectWiseNotifier()
    try:
        cw_companies = await notifier.fetch_companies(client, cfg)
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Could not fetch ConnectWise companies: {redact_secrets(str(exc))}",
        ) from exc

    by_name = {c["name"].strip().lower(): c["identifier"] for c in cw_companies}
    by_ident = {c["identifier"].strip().lower(): c["identifier"] for c in cw_companies}
    matched = 0

    async with db.connect() as conn:
        for org in orgs:
            if (org.get("cw_company_identifier") or "").strip():
                continue
            norm = (org.get("org_name") or "").strip().lower()
            ident = by_name.get(norm) or by_ident.get(norm)
            if not ident:
                # Fuzzy prefix / stripped punctuation fallback
                compact = "".join(ch_c for ch_c in norm if ch_c.isalnum())
                for cw_c in cw_companies:
                    cw_compact = "".join(ch_c for ch_c in cw_c["name"].lower() if ch_c.isalnum())
                    if compact and compact == cw_compact:
                        ident = cw_c["identifier"]
                        break
            if ident:
                await conn.execute(
                    "UPDATE ninjaone_orgs SET cw_company_identifier = ? WHERE org_id = ?",
                    (ident, int(org["org_id"])),
                )
                matched += 1
        await conn.commit()

    return {"status": "ok", "cw_companies_loaded": len(cw_companies), "newly_mapped": matched}
