"""FIRST EPSS batch enrichment for watchlist-matched CVEs."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from app.database import Database, utc_now_iso
from app.pollers.http_client import get_limited

logger = logging.getLogger("vulnpulse.epss")

EPSS_API_URL = "https://api.first.org/data/v1/epss"
BATCH_SIZE = 50
_SQL_CHUNK_SIZE = 500
_BATCH_DELAY_SECONDS = 0.1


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
        fresh_map: dict[str, str | None] = {}
        async with db.connect() as conn:
            for idx in range(0, len(unique_ids), _SQL_CHUNK_SIZE):
                chunk = unique_ids[idx : idx + _SQL_CHUNK_SIZE]
                placeholders = ",".join("?" for _ in chunk)
                cursor = await conn.execute(
                    f"SELECT cve_id, epss_updated_at FROM vulnerabilities WHERE cve_id IN ({placeholders})",
                    chunk,
                )
                for r in await cursor.fetchall():
                    fresh_map[r["cve_id"]] = r["epss_updated_at"]

        for cid in unique_ids:
            updated_at = fresh_map.get(cid)
            if not updated_at or updated_at < cutoff:
                to_fetch.append(cid)

    if not to_fetch:
        return 0

    enriched = 0
    now = utc_now_iso()

    for i in range(0, len(to_fetch), BATCH_SIZE):
        if i > 0 and _BATCH_DELAY_SECONDS > 0:
            await asyncio.sleep(_BATCH_DELAY_SECONDS)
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


async def enrich_epss_backfill(
    db: Database,
    client: httpx.AsyncClient,
    *,
    force: bool = False,
) -> dict[str, Any]:
    """Backfill/refresh FIRST EPSS for all CISA KEVs and open watchlist-matched CVEs."""
    async with db.connect() as conn:
        cur = await conn.execute(
            """
            SELECT cve_id
            FROM vulnerabilities
            WHERE is_kev = 1
               OR (status = 'open' AND matched_rules_json != '[]')
            ORDER BY is_kev DESC, updated_at DESC
            """
        )
        cve_ids = [r["cve_id"] for r in await cur.fetchall()]

    enriched = await enrich_epss_for_cves(db, client, cve_ids, force=force)
    return {
        "status": "ok",
        "candidates": len(cve_ids),
        "enriched": enriched,
    }
