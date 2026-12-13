"""Shared cross-integration company sync and manual mapping API endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request

from app.models import CompanySyncRequest, NinjaOneOrgMapUpdate
from app.notifiers import decrypt_channel_config
from app.security.rbac import require_role
from app.services.audit import record_audit_from_request
from app.services.company_sync import get_shared_company_mapping, sync_connectwise_companies
from app.utils.net_guard import BlockedDestinationError, assert_safe_url
from app.utils.redact import redact_secrets

router = APIRouter(
    prefix="/integrations/companies",
    tags=["companies"],
    dependencies=[Depends(require_role("admin"))],
)


@router.get("")
async def read_shared_company_mapping(request: Request) -> dict[str, Any]:
    return await get_shared_company_mapping(request.app.state.db)


@router.post("/connectwise/sync")
async def sync_cw_companies_endpoint(
    request: Request,
    body: CompanySyncRequest | None = None,
) -> dict[str, Any]:
    db = request.app.state.db
    client = request.app.state.http_client
    ch_id = body.channel_id if body else None

    async with db.connect() as conn:
        if ch_id is not None:
            cur = await conn.execute(
                "SELECT * FROM notification_channels WHERE id = ? AND channel_type = 'connectwise'",
                (int(ch_id),),
            )
        else:
            cur = await conn.execute(
                "SELECT * FROM notification_channels WHERE channel_type = 'connectwise' ORDER BY enabled DESC, id ASC LIMIT 1"
            )
        ch = await cur.fetchone()

    if not ch:
        raise HTTPException(status_code=400, detail="Configure and save a ConnectWise PSA integration first.")

    cfg = decrypt_channel_config(db.secret_box, "connectwise", ch["config_json"])
    site_url = str(cfg.get("site_url") or "").strip()
    if site_url:
        try:
            await assert_safe_url(site_url)
        except BlockedDestinationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        res = await sync_connectwise_companies(db, client, channel_id=int(ch["id"]))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"ConnectWise company sync failed: {redact_secrets(str(exc))}") from exc

    await record_audit_from_request(
        request,
        action="integration.cw_companies_synced",
        category="sync",
        target="ConnectWise PSA",
        detail=f"Synced {res['synced']} ConnectWise company(ies) (types={res['types_filter'] or 'ALL'}).",
    )
    return res


@router.put("/ninjaone/{org_id}")
async def map_ninjaone_org(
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
                "SELECT cw_company_id, identifier, name FROM cw_companies WHERE cw_company_id = ?",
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
        else:
            cw_id = None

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
        action="integration.company_mapped",
        category="config",
        target=row["org_name"],
        detail=f"Mapped '{row['org_name']}' -> '{comp_id or '(unmapped)'}' (cw_company_id={cw_id}, internal={bool(is_int)}).",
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
