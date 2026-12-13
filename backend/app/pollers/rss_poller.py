"""Concurrent RSS/Atom security feed poller with ETag/Last-Modified caching."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import httpx

from app.database import Database, utc_now_iso
from app.pollers.epss import enrich_epss_for_cves
from app.pollers.http_client import get_limited
from app.pollers.nvd_cve import enrich_nvd_cvss_for_cves
from app.services.blog_mentions import get_cve_blog_source_counts
from app.services.dispatcher import dispatch_alerts_for_cves, dispatch_article_alerts
from app.services.matcher import evaluate_vulnerabilities
from app.services.psa_sync import append_blog_mentions_to_open_psa_tickets
from app.utils.redact import redact_secrets
from app.utils.rss_parser import parse_feed

logger = logging.getLogger("vulnpulse.rss")
MAX_ITEMS_PER_FEED = 200
MAX_ARTICLES_PER_POLL_ALERT = 5


def _matches_feed_keywords(title: str, summary: str, cve_ids: list[str], keyword_filter: str) -> bool:
    tokens = [tok.strip().lower() for tok in (keyword_filter or "").split(",") if tok.strip()]
    if not tokens:
        return True
    haystack = " ".join([title or "", summary or "", " ".join(cve_ids or [])]).lower()
    return any(tok in haystack for tok in tokens)


async def _poll_single_feed(
    db: Database,
    client: httpx.AsyncClient,
    feed: dict[str, Any],
    sem: asyncio.Semaphore,
    force: bool = False,
) -> dict[str, Any]:
    feed_id = int(feed["id"])
    url = feed["url"]
    now = utc_now_iso()

    async with sem:
        headers: dict[str, str] = {}
        if not force:
            if feed.get("etag"):
                headers["If-None-Match"] = feed["etag"]
            if feed.get("last_modified"):
                headers["If-Modified-Since"] = feed["last_modified"]

        try:
            resp = await get_limited(
                client,
                url,
                max_bytes=5 * 1024 * 1024,
                allow_private=False,
                headers=headers,
            )
            if resp.status_code == 304:
                async with db.connect() as conn:
                    await conn.execute(
                        "UPDATE rss_feeds SET last_polled_at = ?, last_error = NULL WHERE id = ?",
                        (now, feed_id),
                    )
                    await conn.commit()
                return {"feed_id": feed_id, "status": "not_modified", "new_items": 0}

            resp.raise_for_status()
            items = parse_feed(resp.text)
            etag = resp.headers.get("ETag") or feed.get("etag")
            last_mod = resp.headers.get("Last-Modified") or feed.get("last_modified")

            inserted = 0
            new_items_for_alert: list[dict[str, Any]] = []
            already_seeded = bool(feed.get("notify_seeded"))

            async with db.connect() as conn:
                existing_cur = await conn.execute(
                    "SELECT guid FROM rss_items WHERE feed_id = ?",
                    (feed_id,),
                )
                existing_guids = {r["guid"] for r in await existing_cur.fetchall()}

                for item in items:
                    is_new = item.guid not in existing_guids
                    cur = await conn.execute(
                        """
                        INSERT INTO rss_items (
                            feed_id, guid, title, link, summary, published_at, cve_ids_json, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(feed_id, guid) DO UPDATE SET
                            title = excluded.title,
                            link = excluded.link,
                            summary = excluded.summary,
                            published_at = COALESCE(excluded.published_at, rss_items.published_at),
                            cve_ids_json = excluded.cve_ids_json
                        """,
                        (
                            feed_id,
                            item.guid,
                            item.title,
                            item.link,
                            item.summary,
                            item.published_at,
                            json.dumps(item.cve_ids),
                            now,
                        ),
                    )
                    if is_new:
                        inserted += 1
                        existing_guids.add(item.guid)
                        new_items_for_alert.append(
                            {
                                "id": cur.lastrowid,
                                "guid": item.guid,
                                "title": item.title,
                                "link": item.link,
                                "summary": item.summary,
                                "published_at": item.published_at,
                                "cve_ids": item.cve_ids,
                            }
                        )

                if not already_seeded:
                    await conn.execute(
                        "UPDATE rss_items SET notified_at = 'seeded' WHERE feed_id = ? AND notified_at IS NULL",
                        (feed_id,),
                    )

                # Keep DB compact by pruning older items beyond MAX_ITEMS_PER_FEED
                await conn.execute(
                    """
                    DELETE FROM rss_items
                    WHERE feed_id = ? AND id NOT IN (
                        SELECT id FROM rss_items
                        WHERE feed_id = ?
                        ORDER BY COALESCE(published_at, created_at) DESC, id DESC
                        LIMIT ?
                    )
                    """,
                    (feed_id, feed_id, MAX_ITEMS_PER_FEED),
                )
                await conn.execute(
                    """
                    UPDATE rss_feeds
                    SET etag = ?, last_modified = ?, last_polled_at = ?, last_error = NULL,
                        notify_seeded = 1
                    WHERE id = ?
                    """,
                    (etag, last_mod, now, feed_id),
                )
                await conn.commit()

            alerts_sent = 0
            if already_seeded and feed.get("notify_enabled") and new_items_for_alert:
                kw_filter = feed.get("keyword_filter") or ""
                matching = [
                    it
                    for it in new_items_for_alert
                    if _matches_feed_keywords(it["title"], it["summary"], it["cve_ids"], kw_filter)
                ]
                to_send = matching[:MAX_ARTICLES_PER_POLL_ALERT]
                overflow = matching[MAX_ARTICLES_PER_POLL_ALERT:]
                if overflow:
                    overflow_ids = [int(it["id"]) for it in overflow if it.get("id")]
                    if overflow_ids:
                        placeholders = ",".join("?" for _ in overflow_ids)
                        async with db.connect() as conn:
                            await conn.execute(
                                f"UPDATE rss_items SET notified_at = 'suppressed_overflow' WHERE id IN ({placeholders})",
                                overflow_ids,
                            )
                            await conn.commit()
                if to_send:
                    d_stats = await dispatch_article_alerts(db, client, feed, to_send)
                    alerts_sent = d_stats.get("sent", 0)

            new_cves = (
                sorted({cid for it in new_items_for_alert for cid in (it.get("cve_ids") or []) if cid})
                if already_seeded
                else []
            )
            new_cve_items = (
                [
                    {
                        "id": int(it["id"]),
                        "feed_name": feed.get("name") or "",
                        "feed_category": feed.get("category") or "Advisory",
                        "title": it.get("title") or "",
                        "link": it.get("link") or "",
                        "summary": it.get("summary") or "",
                        "cve_ids": list(it.get("cve_ids") or []),
                    }
                    for it in new_items_for_alert
                    if it.get("id") and it.get("cve_ids")
                ]
                if already_seeded
                else []
            )

            return {
                "feed_id": feed_id,
                "status": "ok",
                "items": len(items),
                "new_items": inserted,
                "alerts_sent": alerts_sent,
                "new_cves": new_cves,
                "new_cve_items": new_cve_items,
            }
        except Exception as exc:
            err_msg = redact_secrets(str(exc))[:300]
            logger.warning("RSS feed '%s' poll failed: %s", feed.get("name"), err_msg)
            async with db.connect() as conn:
                await conn.execute(
                    "UPDATE rss_feeds SET last_polled_at = ?, last_error = ? WHERE id = ?",
                    (now, err_msg, feed_id),
                )
                await conn.commit()
            return {"feed_id": feed_id, "status": "error", "error": err_msg}


async def poll_rss_feeds(
    db: Database,
    client: httpx.AsyncClient,
    feed_id: int | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Poll enabled RSS feeds (or a single feed by ID) concurrently."""
    async with db.connect() as conn:
        if feed_id is not None:
            cursor = await conn.execute("SELECT * FROM rss_feeds WHERE id = ?", (feed_id,))
        else:
            cursor = await conn.execute("SELECT * FROM rss_feeds WHERE enabled = 1 ORDER BY id ASC")
        feeds = [dict(r) for r in await cursor.fetchall()]

    if not feeds:
        return {"status": "ok", "feeds_polled": 0, "results": []}

    sem = asyncio.Semaphore(5)
    results = await asyncio.gather(
        *[_poll_single_feed(db, client, feed, sem, force=force) for feed in feeds]
    )

    candidate_cves = sorted(
        {cid for res in results for cid in (res.get("new_cves") or []) if cid}
    )
    new_cve_items = [
        it for res in results for it in (res.get("new_cve_items") or [])
    ]
    trending_alerts = 0
    psa_blog_notes = 0
    if candidate_cves:
        async with db.connect() as conn:
            t_cur = await conn.execute(
                "SELECT min_blog_sources FROM watchlist_rules WHERE enabled = 1 AND min_blog_sources > 0"
            )
            trending_rows = await t_cur.fetchall()

        if trending_rows:
            min_needed = min(int(r["min_blog_sources"]) for r in trending_rows)
            source_counts = await get_cve_blog_source_counts(db)
            crossed = [cid for cid in candidate_cves if source_counts.get(cid, 0) >= min_needed]

            if crossed:
                now = utc_now_iso()
                placeholders = ",".join("?" for _ in crossed)
                async with db.connect() as conn:
                    ex_cur = await conn.execute(
                        f"SELECT cve_id FROM vulnerabilities WHERE cve_id IN ({placeholders})",
                        crossed,
                    )
                    existing_cids = {r["cve_id"] for r in await ex_cur.fetchall()}
                    for cid in crossed:
                        if cid not in existing_cids:
                            await conn.execute(
                                """
                                INSERT INTO vulnerabilities (
                                    cve_id, title, description, vendor, product,
                                    severity, source, published_at, last_modified_at,
                                    status, created_at, updated_at
                                ) VALUES (?, ?, '', '', '', 'UNKNOWN', 'blog_trending', ?, ?, 'open', ?, ?)
                                """,
                                (
                                    cid,
                                    f"Trending across {source_counts[cid]} security feeds ({cid})",
                                    now,
                                    now,
                                    now,
                                    now,
                                ),
                            )
                    await conn.commit()

                await enrich_nvd_cvss_for_cves(db, client, crossed)
                matched_map = await evaluate_vulnerabilities(db, crossed)
                trending_matches = {
                    cid: rules
                    for cid, rules in matched_map.items()
                    if any(int(r.get("min_blog_sources") or 0) > 0 for r in rules)
                }
                if trending_matches:
                    await enrich_epss_for_cves(db, client, list(trending_matches.keys()))
                    d_stats = await dispatch_alerts_for_cves(db, client, trending_matches)
                    trending_alerts = d_stats.get("sent", 0)

    if new_cve_items:
        note_stats = await append_blog_mentions_to_open_psa_tickets(db, client, new_cve_items)
        psa_blog_notes = note_stats.get("posted", 0)

    return {
        "status": "ok",
        "feeds_polled": len(feeds),
        "results": results,
        "trending_alerts": trending_alerts,
        "psa_blog_notes": psa_blog_notes,
    }
