"""Watchlist rules CRUD and JSON/YAML import/export endpoints."""

from __future__ import annotations

import json
from typing import Any

import yaml
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response

from app.database import parse_json_list, utc_now_iso
from app.security.rbac import require_role
from app.models import (
    WatchlistImportPayload,
    WatchlistRuleCreate,
    WatchlistRuleOut,
    WatchlistRuleUpdate,
)
from app.services.audit import record_audit_from_request
from app.services.matcher import evaluate_vulnerabilities

router = APIRouter(prefix="/watchlist", tags=["watchlist"])
MAX_IMPORT_RULES = 500
_MAX_YAML_ALIASES = 50


class _LimitedSafeLoader(yaml.SafeLoader):
    def __init__(self, stream: Any):
        super().__init__(stream)
        self._alias_count = 0

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            self._alias_count += 1
            if self._alias_count > _MAX_YAML_ALIASES:
                raise yaml.YAMLError("YAML alias expansion limit exceeded.")
        return super().compose_node(parent, index)


def _row_to_rule(row: Any) -> WatchlistRuleOut:
    return WatchlistRuleOut(
        id=row["id"],
        name=row["name"],
        vendor_keyword=row["vendor_keyword"],
        product_keyword=row["product_keyword"],
        min_cvss=float(row["min_cvss"]),
        kev_only=bool(row["kev_only"]),
        min_blog_sources=int(row["min_blog_sources"] or 0),
        enabled=bool(row["enabled"]),
        channel_ids=parse_json_list(row["channel_ids_json"]),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


async def _schedule_open_matched_epss(request: Request, matched_map: dict[str, Any]) -> None:
    if not matched_map:
        return
    scheduler = getattr(request.app.state, "scheduler", None)
    if not scheduler:
        return
    db = request.app.state.db
    async with db.connect() as conn:
        cur = await conn.execute(
            """
            SELECT cve_id
            FROM vulnerabilities
            WHERE status = 'open'
              AND matched_rules_json != '[]'
            """
        )
        open_ids = [r["cve_id"] for r in await cur.fetchall()]
    if open_ids:
        scheduler.schedule_epss_for_cves(open_ids)


@router.get("", response_model=list[WatchlistRuleOut])
async def list_rules(request: Request) -> list[WatchlistRuleOut]:
    db = request.app.state.db
    async with db.connect() as conn:
        cur = await conn.execute("SELECT * FROM watchlist_rules ORDER BY id DESC")
        return [_row_to_rule(r) for r in await cur.fetchall()]


@router.get("/export")
async def export_rules(
    request: Request,
    format: str = Query(default="json", pattern="^(json|yaml)$"),
) -> Response:
    db = request.app.state.db
    async with db.connect() as conn:
        cur = await conn.execute("SELECT * FROM watchlist_rules ORDER BY id ASC")
        rows = await cur.fetchall()

    exported = [
        {
            "name": r["name"],
            "vendor_keyword": r["vendor_keyword"],
            "product_keyword": r["product_keyword"],
            "min_cvss": float(r["min_cvss"]),
            "kev_only": bool(r["kev_only"]),
            "min_blog_sources": int(r["min_blog_sources"] or 0),
            "enabled": bool(r["enabled"]),
            "channel_ids": parse_json_list(r["channel_ids_json"]),
        }
        for r in rows
    ]

    if format == "yaml":
        body = yaml.safe_dump({"rules": exported}, sort_keys=False)
        return Response(
            content=body,
            media_type="application/x-yaml",
            headers={"Content-Disposition": 'attachment; filename="vulnpulse-watchlist.yaml"'},
        )

    body = json.dumps({"rules": exported}, indent=2)
    return Response(
        content=body,
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="vulnpulse-watchlist.json"'},
    )


@router.post("/import", dependencies=[Depends(require_role("analyst"))])
async def import_rules(payload: WatchlistImportPayload, request: Request) -> dict[str, Any]:
    db = request.app.state.db
    raw_rules: list[WatchlistRuleCreate] = []

    if payload.rules is not None:
        raw_rules = payload.rules
    elif payload.content is not None:
        text = payload.content.strip()
        if not text:
            raise HTTPException(status_code=400, detail="Import content is empty.")
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            try:
                parsed = yaml.load(text, Loader=_LimitedSafeLoader)
            except yaml.YAMLError as exc:
                raise HTTPException(status_code=400, detail=f"Invalid JSON or YAML: {exc}") from exc

        if isinstance(parsed, dict) and isinstance(parsed.get("rules"), list):
            items = parsed["rules"]
        elif isinstance(parsed, list):
            items = parsed
        else:
            raise HTTPException(status_code=400, detail="Expected a list of rules or {'rules': [...]}.")

        if len(items) > MAX_IMPORT_RULES:
            raise HTTPException(
                status_code=400,
                detail=f"At most {MAX_IMPORT_RULES} watchlist rules may be imported at once.",
            )

        try:
            raw_rules = [WatchlistRuleCreate.model_validate(item) for item in items]
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid rule entry: {exc}") from exc
    else:
        raise HTTPException(status_code=400, detail="Provide either 'content' or 'rules'.")

    now = utc_now_iso()
    imported_count = 0
    async with db.connect() as conn:
        if payload.replace:
            await conn.execute("DELETE FROM watchlist_rules")

        for rule in raw_rules:
            await conn.execute(
                """
                INSERT INTO watchlist_rules (
                    name, vendor_keyword, product_keyword, min_cvss, kev_only,
                    min_blog_sources, enabled, channel_ids_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rule.name.strip(),
                    rule.vendor_keyword.strip(),
                    rule.product_keyword.strip(),
                    float(rule.min_cvss),
                    1 if rule.kev_only else 0,
                    int(rule.min_blog_sources or 0),
                    1 if rule.enabled else 0,
                    json.dumps(rule.channel_ids),
                    now,
                    now,
                ),
            )
            imported_count += 1
        await conn.commit()

    matched_map = await evaluate_vulnerabilities(db)
    await _schedule_open_matched_epss(request, matched_map)
    await record_audit_from_request(
        request,
        action="rule.imported",
        category="config",
        target="watchlist",
        detail=f"Imported {imported_count} watchlist rules (replace={payload.replace}).",
    )
    return {"status": "ok", "imported": imported_count, "replaced": payload.replace}


@router.post("", response_model=WatchlistRuleOut, status_code=201, dependencies=[Depends(require_role("analyst"))])
async def create_rule(body: WatchlistRuleCreate, request: Request) -> WatchlistRuleOut:
    db = request.app.state.db
    now = utc_now_iso()
    async with db.connect() as conn:
        cur = await conn.execute(
            """
            INSERT INTO watchlist_rules (
                name, vendor_keyword, product_keyword, min_cvss, kev_only,
                min_blog_sources, enabled, channel_ids_json, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                body.name.strip(),
                body.vendor_keyword.strip(),
                body.product_keyword.strip(),
                float(body.min_cvss),
                1 if body.kev_only else 0,
                int(body.min_blog_sources or 0),
                1 if body.enabled else 0,
                json.dumps(body.channel_ids),
                now,
                now,
            ),
        )
        rule_id = cur.lastrowid
        await conn.commit()
        sel = await conn.execute("SELECT * FROM watchlist_rules WHERE id = ?", (rule_id,))
        row = await sel.fetchone()

    matched_map = await evaluate_vulnerabilities(db)
    await _schedule_open_matched_epss(request, matched_map)
    await record_audit_from_request(
        request,
        action="rule.created",
        category="config",
        target=row["name"],
        detail=f"Created watchlist rule '{row['name']}'.",
    )
    return _row_to_rule(row)


@router.put("/{rule_id}", response_model=WatchlistRuleOut, dependencies=[Depends(require_role("analyst"))])
async def update_rule(rule_id: int, body: WatchlistRuleUpdate, request: Request) -> WatchlistRuleOut:
    db = request.app.state.db
    now = utc_now_iso()
    async with db.connect() as conn:
        cur = await conn.execute("SELECT * FROM watchlist_rules WHERE id = ?", (rule_id,))
        existing = await cur.fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Watchlist rule not found.")

        name = body.name.strip() if body.name is not None else existing["name"]
        vendor = body.vendor_keyword.strip() if body.vendor_keyword is not None else existing["vendor_keyword"]
        product = body.product_keyword.strip() if body.product_keyword is not None else existing["product_keyword"]
        min_cvss = float(body.min_cvss) if body.min_cvss is not None else float(existing["min_cvss"])
        kev_only = (1 if body.kev_only else 0) if body.kev_only is not None else existing["kev_only"]
        min_blog_sources = (
            int(body.min_blog_sources)
            if body.min_blog_sources is not None
            else int(existing["min_blog_sources"] or 0)
        )
        enabled = (1 if body.enabled else 0) if body.enabled is not None else existing["enabled"]
        channel_ids_json = (
            json.dumps(body.channel_ids) if body.channel_ids is not None else existing["channel_ids_json"]
        )

        await conn.execute(
            """
            UPDATE watchlist_rules
            SET name = ?, vendor_keyword = ?, product_keyword = ?, min_cvss = ?,
                kev_only = ?, min_blog_sources = ?, enabled = ?, channel_ids_json = ?, updated_at = ?
            WHERE id = ?
            """,
            (name, vendor, product, min_cvss, kev_only, min_blog_sources, enabled, channel_ids_json, now, rule_id),
        )
        await conn.commit()
        sel = await conn.execute("SELECT * FROM watchlist_rules WHERE id = ?", (rule_id,))
        row = await sel.fetchone()

    matched_map = await evaluate_vulnerabilities(db)
    await _schedule_open_matched_epss(request, matched_map)
    await record_audit_from_request(
        request,
        action="rule.updated",
        category="config",
        target=row["name"],
        detail=f"Updated watchlist rule '{row['name']}'.",
    )
    return _row_to_rule(row)


@router.patch("/{rule_id}/toggle", response_model=WatchlistRuleOut, dependencies=[Depends(require_role("analyst"))])
async def toggle_rule(rule_id: int, request: Request) -> WatchlistRuleOut:
    db = request.app.state.db
    now = utc_now_iso()
    async with db.connect() as conn:
        cur = await conn.execute("SELECT enabled FROM watchlist_rules WHERE id = ?", (rule_id,))
        row = await cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Watchlist rule not found.")
        new_val = 0 if row["enabled"] else 1
        await conn.execute(
            "UPDATE watchlist_rules SET enabled = ?, updated_at = ? WHERE id = ?",
            (new_val, now, rule_id),
        )
        await conn.commit()
        sel = await conn.execute("SELECT * FROM watchlist_rules WHERE id = ?", (rule_id,))
        updated = await sel.fetchone()

    matched_map = await evaluate_vulnerabilities(db)
    if new_val == 1:
        await _schedule_open_matched_epss(request, matched_map)
    return _row_to_rule(updated)


@router.delete("/{rule_id}", dependencies=[Depends(require_role("analyst"))])
async def delete_rule(rule_id: int, request: Request) -> dict[str, str]:
    db = request.app.state.db
    async with db.connect() as conn:
        cur = await conn.execute("DELETE FROM watchlist_rules WHERE id = ?", (rule_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Watchlist rule not found.")
        await conn.commit()

    await evaluate_vulnerabilities(db)
    await record_audit_from_request(
        request,
        action="rule.deleted",
        category="config",
        target=f"rule:{rule_id}",
        detail=f"Deleted watchlist rule #{rule_id}.",
    )
    return {"status": "deleted"}
