"""FIRST EPSS batch enrichment for watchlist-matched CVEs."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

import httpx

from app.database import Database, utc_now_iso
from app.pollers.http_client import get_limited

logger = logging.getLogger("vulnpulse.epss")

EPSS_API_URL = "https://api.first.org/data/v1/epss"
BATCH_SIZE = 50


async def enrich_epss_for_cves(
    db: Database,
    client: httpx.AsyncClient,
    cve_ids: list[str],
    force: bool = False,
) -> int:
    """Query FIRST EPSS API only for the supplied matched CVE IDs."""
    unique_ids = sorted({c.strip().upper() for c in cve_ids if c and c.strip()})
    if not unique_ids:
        return 0

    cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    to_fetch: list[str] = []

    if force:
        to_fetch = unique_ids
    else:
        placeholders = ",".join("?" for _ in unique_ids)
        async with db.connect() as conn:
            cursor = await conn.execute(
                f"SELECT cve_id, epss_updated_at FROM vulnerabilities WHERE cve_id IN ({placeholders})",
                unique_ids,
            )
            rows = await cursor.fetchall()
            fresh_map = {r["cve_id"]: r["epss_updated_at"] for r in rows}

        for cid in unique_ids:
            updated_at = fresh_map.get(cid)
            if not updated_at or updated_at < cutoff:
                to_fetch.append(cid)

    if not to_fetch:
        return 0

    enriched = 0
    now = utc_now_iso()

    for i in range(0, len(to_fetch), BATCH_SIZE):
        batch = to_fetch[i : i + BATCH_SIZE]
        try:
            resp = await get_limited(
                client,
                EPSS_API_URL,
                max_bytes=2 * 1024 * 1024,
                params={"cve": ",".join(batch)},
            )
            resp.raise_for_status()
            payload = resp.json()
        except Exception as exc:
            logger.warning("EPSS batch lookup failed for %d CVEs: %s", len(batch), exc)
            continue

        entries = payload.get("data") or []
        if not entries:
            continue

        async with db.connect() as conn:
            for item in entries:
                cve = (item.get("cve") or "").strip().upper()
                if not cve:
                    continue
                try:
                    score = float(item["epss"]) if item.get("epss") is not None else None
                    percentile = (
                        float(item["percentile"]) if item.get("percentile") is not None else None
                    )
                except (TypeError, ValueError):
                    continue
                await conn.execute(
                    """
                    UPDATE vulnerabilities
                    SET epss_score = ?, epss_percentile = ?, epss_updated_at = ?, updated_at = ?
                    WHERE cve_id = ?
                    """,
                    (score, percentile, now, now, cve),
                )
                enriched += 1
            await conn.commit()

    return enriched
