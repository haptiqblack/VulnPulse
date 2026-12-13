"""Shared cross-integration company directory sync and read-only matching suggestions."""

from __future__ import annotations

import difflib
import json
import re
from typing import Any

import httpx

from app.database import Database, parse_json_list, utc_now_iso
from app.notifiers import decrypt_channel_config
from app.notifiers.connectwise import ConnectWiseNotifier
from app.utils.redact import redact_secrets

_COMPANY_STOPWORDS = {
    "inc",
    "incorporated",
    "llc",
    "llp",
    "ltd",
    "limited",
    "corp",
    "corporation",
    "co",
    "company",
    "pllc",
    "pc",
    "lp",
    "group",
    "holdings",
    "the",
}


def normalize_company_sync_types(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(t).strip() for t in raw if str(t).strip()]
    if isinstance(raw, str):
        return [part.strip() for part in raw.split(",") if part.strip()]
    return []


def _normalize_company_name(name: str) -> str:
    cleaned = (name or "").lower().replace("&", " and ")
    cleaned = re.sub(r"[^a-z0-9\s]", " ", cleaned)
    tokens = [tok for tok in cleaned.split() if tok and tok not in _COMPANY_STOPWORDS]
    return " ".join(tokens)


def suggest_cw_company(org_name: str, cw_companies: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Compute a read-only ConnectWise company suggestion for an unmapped org (never writes to DB)."""
    raw_org = (org_name or "").strip()
    if not raw_org or not cw_companies:
        return None

    org_low = raw_org.lower()
    org_norm = _normalize_company_name(raw_org)
    org_tokens = set(org_norm.split()) if org_norm else set()

    best: dict[str, Any] | None = None
    best_score = 0.0

    for cw in cw_companies:
        cw_name = str(cw.get("name") or "").strip()
        cw_ident = str(cw.get("identifier") or "").strip()
        if not cw_name or not cw_ident:
            continue

        cw_low = cw_name.lower()
        cw_ident_low = cw_ident.lower()

        if org_low == cw_low:
            return {
                "cw_company_id": int(cw["cw_company_id"]),
                "identifier": cw_ident,
                "name": cw_name,
                "status_name": cw.get("status_name", ""),
                "confidence": "exact",
                "score": 1.0,
                "reason": "Exact name match",
            }
        if org_low == cw_ident_low:
            return {
                "cw_company_id": int(cw["cw_company_id"]),
                "identifier": cw_ident,
                "name": cw_name,
                "status_name": cw.get("status_name", ""),
                "confidence": "exact",
                "score": 1.0,
                "reason": "Exact identifier match",
            }

        cw_norm = _normalize_company_name(cw_name)
        if org_norm and cw_norm and org_norm == cw_norm:
            candidate = {
                "cw_company_id": int(cw["cw_company_id"]),
                "identifier": cw_ident,
                "name": cw_name,
                "status_name": cw.get("status_name", ""),
                "confidence": "high",
                "score": 0.95,
                "reason": "Same name (ignoring legal suffix/punctuation)",
            }
            if 0.95 > best_score:
                best_score = 0.95
                best = candidate
            continue

        if not org_norm or not cw_norm:
            continue

        seq = difflib.SequenceMatcher(None, org_norm, cw_norm).ratio()
        cw_tokens = set(cw_norm.split())
        union = org_tokens | cw_tokens
        jac = (len(org_tokens & cw_tokens) / len(union)) if union else 0.0
        score = max(seq, 0.55 * seq + 0.45 * jac)

        if min(len(org_norm), len(cw_norm)) >= 4 and (
            org_norm.startswith(cw_norm + " ")
            or cw_norm.startswith(org_norm + " ")
            or f" {cw_norm} " in f" {org_norm} "
            or f" {org_norm} " in f" {cw_norm} "
        ):
            score = max(score, 0.80)

        if score >= 0.72 and score > best_score:
            best_score = score
            best = {
                "cw_company_id": int(cw["cw_company_id"]),
                "identifier": cw_ident,
                "name": cw_name,
                "status_name": cw.get("status_name", ""),
                "confidence": "suggested",
                "score": round(score, 2),
                "reason": "Similar company name",
            }

    return best


async def _find_connectwise_channel(db: Database, channel_id: int | None = None) -> dict[str, Any] | None:
    async with db.connect() as conn:
        if channel_id is not None:
            cur = await conn.execute(
                "SELECT * FROM notification_channels WHERE id = ? AND channel_type = 'connectwise'",
                (int(channel_id),),
            )
            row = await cur.fetchone()
            return dict(row) if row else None

        cur = await conn.execute(
            """
            SELECT * FROM notification_channels
            WHERE channel_type = 'connectwise'
            ORDER BY enabled DESC, id ASC
            LIMIT 1
            """
        )
        row = await cur.fetchone()
        return dict(row) if row else None


async def sync_connectwise_companies(
    db: Database,
    client: httpx.AsyncClient,
    *,
    channel_id: int | None = None,
) -> dict[str, Any]:
    """Sync ConnectWise companies filtered by configured Company Types into local cache."""
    ch = await _find_connectwise_channel(db, channel_id=channel_id)
    if not ch:
        raise ValueError("Configure and save a ConnectWise PSA integration before syncing companies.")

    cfg = decrypt_channel_config(db.secret_box, "connectwise", ch["config_json"])
    type_names = normalize_company_sync_types(cfg.get("company_sync_types"))
    sync_all = bool(cfg.get("company_sync_all_types", False))
    active_only = bool(cfg.get("company_sync_active_only", True))

    if not type_names and not sync_all:
        raise ValueError(
            "Select at least one ConnectWise Company Type in ConnectWise PSA settings (or enable Sync All Company Types) before syncing."
        )

    now = utc_now_iso()
    ch_id = int(ch["id"])
    notifier = ConnectWiseNotifier()
    try:
        companies = await notifier.fetch_companies(
            client,
            cfg,
            type_names=None if sync_all else type_names,
            active_only=active_only,
        )
        async with db.connect() as conn:
            await conn.execute("DELETE FROM cw_companies WHERE channel_id = ?", (ch_id,))
            if companies:
                await conn.executemany(
                    """
                    INSERT INTO cw_companies (
                        cw_company_id, channel_id, identifier, name, status_name,
                        types_json, deleted_flag, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            int(c["cw_company_id"]),
                            ch_id,
                            c["identifier"],
                            c["name"],
                            c.get("status_name", ""),
                            json.dumps(c.get("types") or []),
                            1 if c.get("deleted_flag") else 0,
                            now,
                        )
                        for c in companies
                    ],
                )
            # Refresh identifier on existing linked NinjaOne orgs if renamed in ConnectWise
            for c in companies:
                await conn.execute(
                    """
                    UPDATE ninjaone_orgs
                    SET cw_company_identifier = ?
                    WHERE cw_company_id = ? AND cw_company_identifier != ?
                    """,
                    (c["identifier"], int(c["cw_company_id"]), c["identifier"]),
                )
            await conn.commit()

        await db.set_setting("cw_companies_last_sync_at", now)
        await db.set_setting("cw_companies_last_error", "")
    except Exception as exc:
        await db.set_setting("cw_companies_last_error", redact_secrets(str(exc))[:300])
        raise

    return {
        "status": "ok",
        "channel_id": ch_id,
        "synced": len(companies),
        "types_filter": type_names,
        "sync_all_types": sync_all,
        "active_only": active_only,
        "synced_at": now,
    }


async def get_shared_company_mapping(db: Database) -> dict[str, Any]:
    """Build cross-integration company correlation state (read-only; never auto-links)."""
    ch = await _find_connectwise_channel(db)
    cw_cfg: dict[str, Any] = {}
    if ch:
        cw_cfg = decrypt_channel_config(db.secret_box, "connectwise", ch["config_json"])

    cw_types_filter = normalize_company_sync_types(cw_cfg.get("company_sync_types"))
    cw_sync_all = bool(cw_cfg.get("company_sync_all_types", False))
    cw_active_only = bool(cw_cfg.get("company_sync_active_only", True))
    cw_last_sync = await db.get_setting("cw_companies_last_sync_at", "")
    cw_last_error = await db.get_setting("cw_companies_last_error", "")

    nj_enabled = (await db.get_setting("ninjaone_enabled", "false")).lower() == "true"
    nj_last_sync = await db.get_setting("ninjaone_last_sync_at", "")

    async with db.connect() as conn:
        cw_cur = await conn.execute(
            """
            SELECT cw_company_id, channel_id, identifier, name, status_name, types_json, deleted_flag, updated_at
            FROM cw_companies
            ORDER BY name ASC
            """
        )
        cw_companies = [
            {
                "cw_company_id": int(r["cw_company_id"]),
                "channel_id": int(r["channel_id"]),
                "identifier": r["identifier"],
                "name": r["name"],
                "status_name": r["status_name"],
                "types": parse_json_list(r["types_json"]),
                "deleted_flag": bool(r["deleted_flag"]),
                "updated_at": r["updated_at"],
            }
            for r in await cw_cur.fetchall()
        ]

        nj_cur = await conn.execute(
            """
            SELECT o.*, COALESCE(COUNT(a.software_name), 0) AS software_count
            FROM ninjaone_orgs o
            LEFT JOIN ninjaone_software_agg a ON a.org_id = o.org_id
            GROUP BY o.org_id
            ORDER BY o.is_internal DESC, o.device_count DESC, o.org_name ASC
            """
        )
        nj_rows_raw = [dict(r) for r in await nj_cur.fetchall()]

    cw_by_id = {c["cw_company_id"]: c for c in cw_companies}
    cw_by_ident_lower = {c["identifier"].strip().lower(): c for c in cw_companies if c["identifier"].strip()}
    linked_cw_ids: set[int] = set()

    ninjaone_rows: list[dict[str, Any]] = []
    matched_count = 0
    suggested_count = 0
    unmapped_count = 0
    stale_count = 0
    internal_count = 0

    for row in nj_rows_raw:
        cw_id_raw = row.get("cw_company_id")
        cw_id = int(cw_id_raw) if cw_id_raw is not None else None
        ident = str(row.get("cw_company_identifier") or "").strip()
        is_internal = bool(row.get("is_internal"))
        if is_internal:
            internal_count += 1

        matched_cw = cw_by_id.get(cw_id) if cw_id is not None else None
        if matched_cw is None and ident:
            matched_cw = cw_by_ident_lower.get(ident.lower())

        suggestion: dict[str, Any] | None = None
        if matched_cw is not None:
            mapping_status = "matched"
            matched_count += 1
            linked_cw_ids.add(matched_cw["cw_company_id"])
        elif cw_id is not None or ident:
            if cw_companies:
                mapping_status = "stale"
                stale_count += 1
            else:
                mapping_status = "mapped_unverified"
                matched_count += 1
        elif is_internal:
            mapping_status = "internal_default"
        else:
            suggestion = suggest_cw_company(row["org_name"], cw_companies)
            if suggestion:
                mapping_status = "suggested"
                suggested_count += 1
            else:
                mapping_status = "unmapped"
                unmapped_count += 1

        ninjaone_rows.append(
            {
                "org_id": int(row["org_id"]),
                "org_name": row["org_name"],
                "device_count": int(row.get("device_count") or 0),
                "software_count": int(row.get("software_count") or 0),
                "cw_company_id": cw_id if cw_id is not None else (matched_cw["cw_company_id"] if matched_cw else None),
                "cw_company_identifier": ident,
                "cw_company": matched_cw,
                "is_internal": is_internal,
                "mapping_status": mapping_status,
                "suggestion": suggestion,
                "updated_at": row["updated_at"],
            }
        )

    unmatched_cw_companies = [c for c in cw_companies if c["cw_company_id"] not in linked_cw_ids]

    return {
        "connectwise": {
            "configured": bool(ch),
            "enabled": bool(ch["enabled"]) if ch else False,
            "channel_id": int(ch["id"]) if ch else None,
            "channel_name": ch["name"] if ch else "",
            "types_filter": cw_types_filter,
            "sync_all_types": cw_sync_all,
            "active_only": cw_active_only,
            "default_company_identifier": str(cw_cfg.get("company_identifier") or "").strip(),
            "last_sync_at": cw_last_sync,
            "last_error": cw_last_error,
        },
        "ninjaone": {
            "enabled": nj_enabled,
            "last_sync_at": nj_last_sync,
        },
        "summary": {
            "cw_company_count": len(cw_companies),
            "ninjaone_org_count": len(ninjaone_rows),
            "matched_count": matched_count,
            "suggested_count": suggested_count,
            "unmapped_count": unmapped_count,
            "stale_count": stale_count,
            "internal_count": internal_count,
            "unmatched_cw_count": len(unmatched_cw_companies),
        },
        "cw_companies": cw_companies,
        "ninjaone_rows": ninjaone_rows,
        "unmatched_cw_companies": unmatched_cw_companies,
    }
