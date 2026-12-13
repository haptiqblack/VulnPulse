"""NVD CVE API v2.0 incremental poller."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from app.database import Database, utc_now_iso
from app.pollers.epss import enrich_epss_for_cves
from app.pollers.http_client import get_limited
from app.services.dispatcher import dispatch_alerts_for_cves
from app.services.matcher import evaluate_vulnerabilities

logger = logging.getLogger("vulnpulse.nvd_cve")

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_PAGES_PER_RUN = 20
RESULTS_PER_PAGE = 500


def _format_nvd_ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")


def _extract_cvss(metrics: dict[str, Any]) -> tuple[float | None, str, str]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        entries = metrics.get(key) or []
        if entries:
            primary = next((e for e in entries if e.get("type") == "Primary"), entries[0])
            cvss_data = primary.get("cvssData") or {}
            score = cvss_data.get("baseScore")
            vector = cvss_data.get("vectorString") or ""
            severity = (cvss_data.get("baseSeverity") or primary.get("baseSeverity") or "UNKNOWN").upper()
            return (float(score) if score is not None else None, vector, severity)

    v2_entries = metrics.get("cvssMetricV2") or []
    if v2_entries:
        primary = v2_entries[0]
        cvss_data = primary.get("cvssData") or {}
        score = cvss_data.get("baseScore")
        vector = cvss_data.get("vectorString") or ""
        severity = (primary.get("baseSeverity") or "UNKNOWN").upper()
        return (float(score) if score is not None else None, vector, severity)

    return None, "", "UNKNOWN"


def _extract_cpes(configurations: list[dict[str, Any]]) -> tuple[str, str, list[str]]:
    cpes: list[str] = []
    vendors: list[str] = []
    products: list[str] = []

    for cfg in configurations or []:
        for node in cfg.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                crit = match.get("criteria") or ""
                if not crit:
                    continue
                if len(cpes) < 25:
                    cpes.append(crit)
                parts = crit.split(":")
                if len(parts) >= 5:
                    v = parts[3].replace("_", " ").strip()
                    p = parts[4].replace("_", " ").strip()
                    if v and v != "*" and v not in vendors:
                        vendors.append(v)
                    if p and p != "*" and p not in products:
                        products.append(p)

    return ", ".join(vendors[:3]), ", ".join(products[:3]), cpes


async def poll_nvd_cves(
    db: Database,
    client: httpx.AsyncClient,
    force: bool = False,
) -> dict[str, Any]:
    """Poll NVD CVE API v2.0 incrementally using lastModStartDate / lastModEndDate."""
    api_key = (await db.get_secret_setting("nvd_api_key", "")).strip()
    watermark_raw = (await db.get_setting("nvd_last_mod_watermark", "")).strip()

    now_dt = datetime.now(timezone.utc)
    if watermark_raw and not force:
        try:
            start_dt = datetime.fromisoformat(watermark_raw.replace("Z", "+00:00"))
            if start_dt.tzinfo is None:
                start_dt = start_dt.replace(tzinfo=timezone.utc)
        except ValueError:
            start_dt = now_dt - timedelta(hours=24)
    else:
        start_dt = now_dt - timedelta(hours=24)

    # NVD allows max 120-day range
    if (now_dt - start_dt).days > 119:
        start_dt = now_dt - timedelta(days=119)

    headers = {"apiKey": api_key} if api_key else {}
    delay_seconds = 0.7 if api_key else 6.2
    start_index = 0
    total_results = 0
    fetched_cves: list[str] = []
    now = utc_now_iso()

    for page in range(MAX_PAGES_PER_RUN):
        params = {
            "lastModStartDate": _format_nvd_ts(start_dt),
            "lastModEndDate": _format_nvd_ts(now_dt),
            "resultsPerPage": RESULTS_PER_PAGE,
            "startIndex": start_index,
        }
        resp = await get_limited(
            client,
            NVD_API_URL,
            max_bytes=25 * 1024 * 1024,
            params=params,
            headers=headers,
        )
        resp.raise_for_status()
        payload = resp.json()

        total_results = int(payload.get("totalResults") or 0)
        vulns = payload.get("vulnerabilities") or []
        if not vulns:
            break

        async with db.connect() as conn:
            cursor = await conn.execute("SELECT cve_id, source FROM vulnerabilities")
            existing_sources = {r["cve_id"]: r["source"] for r in await cursor.fetchall()}

            for wrapper in vulns:
                cve = wrapper.get("cve") or {}
                cve_id = (cve.get("id") or "").strip().upper()
                if not cve_id:
                    continue

                descs = cve.get("descriptions") or []
                en_desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
                if not en_desc and descs:
                    en_desc = descs[0].get("value", "")
                en_desc = en_desc.strip()

                cvss_score, cvss_vector, severity = _extract_cvss(cve.get("metrics") or {})
                vendor, product, cpes = _extract_cpes(cve.get("configurations") or [])

                refs = [
                    r.get("url")
                    for r in (cve.get("references") or [])
                    if isinstance(r, dict)
                    and isinstance(r.get("url"), str)
                    and r.get("url", "").strip().lower().startswith(("http://", "https://"))
                ][:10]

                title = f"{vendor} {product}".strip()
                if title:
                    title = f"{title} ({cve_id})"
                else:
                    title = (en_desc[:100].rstrip() + "...") if len(en_desc) > 100 else (en_desc or cve_id)

                prev_source = existing_sources.get(cve_id, "")
                source = "both" if prev_source in {"cisa_kev", "both"} else "nvd"
                published_at = cve.get("published")
                last_modified_at = cve.get("lastModified") or now

                await conn.execute(
                    """
                    INSERT INTO vulnerabilities (
                        cve_id, title, description, vendor, product, cpe_matches_json,
                        cvss_score, cvss_vector, severity,
                        source, references_json, published_at, last_modified_at,
                        status, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'catalog', ?, ?)
                    ON CONFLICT(cve_id) DO UPDATE SET
                        title = CASE WHEN vulnerabilities.title = '' THEN excluded.title ELSE vulnerabilities.title END,
                        description = CASE WHEN excluded.description != '' THEN excluded.description ELSE vulnerabilities.description END,
                        vendor = CASE WHEN vulnerabilities.vendor = '' THEN excluded.vendor ELSE vulnerabilities.vendor END,
                        product = CASE WHEN vulnerabilities.product = '' THEN excluded.product ELSE vulnerabilities.product END,
                        cpe_matches_json = CASE WHEN excluded.cpe_matches_json != '[]' THEN excluded.cpe_matches_json ELSE vulnerabilities.cpe_matches_json END,
                        cvss_score = COALESCE(excluded.cvss_score, vulnerabilities.cvss_score),
                        cvss_vector = CASE WHEN excluded.cvss_vector != '' THEN excluded.cvss_vector ELSE vulnerabilities.cvss_vector END,
                        severity = CASE WHEN excluded.severity != 'UNKNOWN' THEN excluded.severity ELSE vulnerabilities.severity END,
                        source = ?,
                        references_json = CASE WHEN excluded.references_json != '[]' THEN excluded.references_json ELSE vulnerabilities.references_json END,
                        published_at = COALESCE(excluded.published_at, vulnerabilities.published_at),
                        last_modified_at = excluded.last_modified_at,
                        updated_at = excluded.updated_at
                    """,
                    (
                        cve_id,
                        title,
                        en_desc,
                        vendor,
                        product,
                        json.dumps(cpes),
                        cvss_score,
                        cvss_vector,
                        severity,
                        source,
                        json.dumps(refs),
                        published_at,
                        last_modified_at,
                        now,
                        now,
                        source,
                    ),
                )
                fetched_cves.append(cve_id)
            await conn.commit()

        start_index += len(vulns)
        if start_index >= total_results or len(vulns) < RESULTS_PER_PAGE:
            break
        if page < MAX_PAGES_PER_RUN - 1:
            await asyncio.sleep(delay_seconds)

    await db.set_setting("nvd_last_mod_watermark", now_dt.replace(microsecond=0).isoformat())

    matched_map = await evaluate_vulnerabilities(db, fetched_cves)
    if matched_map:
        await enrich_epss_for_cves(db, client, list(matched_map.keys()))
        dispatch_stats = await dispatch_alerts_for_cves(db, client, matched_map)
    else:
        dispatch_stats = {"evaluated": 0, "sent": 0, "skipped": 0, "failed": 0}

    return {
        "status": "ok",
        "total_results": total_results,
        "processed": len(fetched_cves),
        "matched": len(matched_map),
        "dispatch": dispatch_stats,
    }


async def enrich_nvd_cvss_for_cves(
    db: Database,
    client: httpx.AsyncClient,
    cve_ids: list[str],
    max_lookups: int = 25,
) -> int:
    """Fetch NVD CVSS score/severity/CPEs for newly added KEVs missing a CVSS score."""
    unique_ids = sorted({c.strip().upper() for c in cve_ids if c and c.strip()})
    if not unique_ids:
        return 0

    placeholders = ",".join("?" for _ in unique_ids)
    async with db.connect() as conn:
        cur = await conn.execute(
            f"""
            SELECT cve_id, description, vendor, product, cpe_matches_json
            FROM vulnerabilities
            WHERE cve_id IN ({placeholders}) AND cvss_score IS NULL
            """,
            unique_ids,
        )
        rows = [dict(r) for r in await cur.fetchall()][:max_lookups]

    if not rows:
        return 0

    api_key = (await db.get_secret_setting("nvd_api_key", "")).strip()
    headers = {"apiKey": api_key} if api_key else {}
    delay = 0.65 if api_key else 1.5
    enriched = 0
    now = utc_now_iso()

    for idx, row in enumerate(rows):
        cid = row["cve_id"]
        try:
            resp = await get_limited(
                client,
                NVD_API_URL,
                max_bytes=2 * 1024 * 1024,
                params={"cveId": cid},
                headers=headers,
            )
            if resp.status_code == 200:
                payload = resp.json()
                vulns = payload.get("vulnerabilities") or []
                if vulns:
                    cve = vulns[0].get("cve") or {}
                    descs = cve.get("descriptions") or []
                    en_desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
                    if not en_desc and descs:
                        en_desc = descs[0].get("value", "")
                    en_desc = en_desc.strip()

                    cvss_score, cvss_vector, severity = _extract_cvss(cve.get("metrics") or {})
                    vendor, product, cpes = _extract_cpes(cve.get("configurations") or [])

                    existing_desc = (row.get("description") or "").strip()
                    existing_vendor = (row.get("vendor") or "").strip()
                    existing_product = (row.get("product") or "").strip()
                    existing_cpes = (row.get("cpe_matches_json") or "").strip()

                    new_desc = en_desc if (en_desc and not existing_desc) else None
                    new_vendor = vendor if (vendor and not existing_vendor) else None
                    new_product = product if (product and not existing_product) else None
                    update_cpes = cpes if (cpes and existing_cpes in ("", "[]")) else None

                    if cvss_score is not None or new_desc:
                        async with db.connect() as conn:
                            await conn.execute(
                                """
                                UPDATE vulnerabilities
                                SET cvss_score = COALESCE(?, cvss_score),
                                    cvss_vector = CASE WHEN ? != '' THEN ? ELSE cvss_vector END,
                                    severity = CASE WHEN ? != 'UNKNOWN' THEN ? ELSE severity END,
                                    description = COALESCE(?, description),
                                    vendor = COALESCE(?, vendor),
                                    product = COALESCE(?, product),
                                    cpe_matches_json = COALESCE(?, cpe_matches_json),
                                    source = CASE WHEN source = 'cisa_kev' THEN 'both' ELSE source END,
                                    updated_at = ?
                                WHERE cve_id = ?
                                """,
                                (
                                    cvss_score,
                                    cvss_vector,
                                    cvss_vector,
                                    severity,
                                    severity,
                                    new_desc,
                                    new_vendor,
                                    new_product,
                                    json.dumps(update_cpes) if update_cpes is not None else None,
                                    now,
                                    cid,
                                ),
                            )
                            await conn.commit()
                        if cvss_score is not None:
                            enriched += 1
        except Exception as exc:
            logger.warning("NVD CVSS enrichment lookup failed for %s: %s", cid, exc)

        if idx < len(rows) - 1:
            await asyncio.sleep(delay)

    return enriched
