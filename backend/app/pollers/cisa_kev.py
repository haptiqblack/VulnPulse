"""CISA Known Exploited Vulnerabilities (KEV) poller with First-Run Seed Mode."""

from __future__ import annotations

import json
import logging
from typing import Any

import httpx

from app.database import Database, utc_now_iso
from app.pollers.epss import enrich_epss_for_cves
from app.pollers.http_client import fetch_with_cache
from app.pollers.nvd_cve import enrich_nvd_cvss_for_cves
from app.services.dispatcher import dispatch_alerts_for_cves
from app.services.matcher import evaluate_vulnerabilities

logger = logging.getLogger("vulnpulse.cisa_kev")

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


async def poll_cisa_kev(
    db: Database,
    client: httpx.AsyncClient,
    seed_mode: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Fetch CISA KEV catalog, upsert vulnerabilities, and alert or seed."""
    resp, status_code, not_modified = await fetch_with_cache(
        client,
        db,
        CISA_KEV_URL,
        bypass_cache=force or seed_mode,
    )
    if not_modified or resp is None:
        return {"status": "not_modified", "http_status": status_code, "total": 0, "new_or_updated": 0}

    data = resp.json()
    vulns = data.get("vulnerabilities") or []
    now = utc_now_iso()

    affected_cves: list[str] = []
    newly_kev_cves: list[str] = []

    async with db.connect() as conn:
        cursor = await conn.execute("SELECT cve_id, is_kev, source FROM vulnerabilities")
        existing = {row["cve_id"]: (bool(row["is_kev"]), row["source"]) for row in await cursor.fetchall()}

        for item in vulns:
            cve_id = (item.get("cveID") or "").strip().upper()
            if not cve_id:
                continue

            vendor = (item.get("vendorProject") or "").strip()
            product = (item.get("product") or "").strip()
            title = (item.get("vulnerabilityName") or cve_id).strip()
            description = (item.get("shortDescription") or "").strip()
            date_added = (item.get("dateAdded") or "").strip() or None
            due_date = (item.get("dueDate") or "").strip() or None
            req_action = (item.get("requiredAction") or "").strip()
            ransomware = (item.get("knownRansomwareCampaignUse") or "").strip()

            prev_kev, prev_source = existing.get(cve_id, (False, ""))
            source = "both" if prev_source in {"nvd", "both"} else "cisa_kev"
            refs_json = json.dumps([CISA_KEV_URL, f"https://nvd.nist.gov/vuln/detail/{cve_id}"])

            await conn.execute(
                """
                INSERT INTO vulnerabilities (
                    cve_id, title, description, vendor, product,
                    severity, is_kev, kev_date_added, kev_due_date,
                    kev_required_action, kev_known_ransomware,
                    source, references_json, published_at, last_modified_at,
                    status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'HIGH', 1, ?, ?, ?, ?, ?, ?, ?, ?, 'catalog', ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    title = CASE WHEN vulnerabilities.title = '' THEN excluded.title ELSE vulnerabilities.title END,
                    description = CASE WHEN vulnerabilities.description = '' THEN excluded.description ELSE vulnerabilities.description END,
                    vendor = CASE WHEN vulnerabilities.vendor = '' THEN excluded.vendor ELSE vulnerabilities.vendor END,
                    product = CASE WHEN vulnerabilities.product = '' THEN excluded.product ELSE vulnerabilities.product END,
                    is_kev = 1,
                    kev_date_added = excluded.kev_date_added,
                    kev_due_date = excluded.kev_due_date,
                    kev_required_action = excluded.kev_required_action,
                    kev_known_ransomware = excluded.kev_known_ransomware,
                    source = ?,
                    updated_at = excluded.updated_at
                """,
                (
                    cve_id,
                    title,
                    description,
                    vendor,
                    product,
                    date_added,
                    due_date,
                    req_action,
                    ransomware,
                    source,
                    refs_json,
                    date_added,
                    date_added or now,
                    now,
                    now,
                    source,
                ),
            )
            affected_cves.append(cve_id)
            if not prev_kev:
                newly_kev_cves.append(cve_id)

        if seed_mode:
            for cve_id in affected_cves:
                for st in ("seeded", "kev_upgraded"):
                    await conn.execute(
                        """
                        INSERT INTO alert_state (cve_id, stage, first_alerted_at, last_alerted_at)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(cve_id, stage) DO UPDATE SET last_alerted_at = excluded.last_alerted_at
                        """,
                        (cve_id, st, now, now),
                    )
        await conn.commit()

    if seed_mode:
        await db.set_setting("kev_seeded", "true")
        await db.set_setting("kev_seeded_at", now)
        await db.set_setting("kev_seeded_count", str(len(affected_cves)))
        await evaluate_vulnerabilities(db, affected_cves)
        logger.info("Seeded %d CISA KEV entries without sending historical alerts.", len(affected_cves))
        return {
            "status": "seeded",
            "total": len(affected_cves),
            "new_or_updated": len(newly_kev_cves),
            "alerts_sent": 0,
        }

    if newly_kev_cves:
        await enrich_nvd_cvss_for_cves(db, client, newly_kev_cves)

    matched_map = await evaluate_vulnerabilities(db, affected_cves)
    matched_new_kevs = {cid: matched_map[cid] for cid in newly_kev_cves if cid in matched_map}
    if matched_new_kevs:
        await enrich_epss_for_cves(db, client, list(matched_new_kevs.keys()))
        dispatch_stats = await dispatch_alerts_for_cves(db, client, matched_new_kevs)
    else:
        dispatch_stats = {"evaluated": 0, "sent": 0, "skipped": 0, "failed": 0}

    return {
        "status": "ok",
        "total": len(affected_cves),
        "new_or_updated": len(newly_kev_cves),
        "matched": len(matched_new_kevs),
        "dispatch": dispatch_stats,
    }
