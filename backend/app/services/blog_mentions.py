"""Aggregates vendor blog and advisory mentions per CVE."""

from __future__ import annotations

from typing import Any

from app.database import Database, parse_json_list
from app.models import BlogMentionOut


async def get_cve_blog_source_counts(db: Database) -> dict[str, int]:
    """Return {cve_id: distinct_feed_count} for CVEs mentioned in RSS/blog items."""
    by_cve: dict[str, set[int]] = {}
    async with db.connect() as conn:
        cur = await conn.execute(
            "SELECT feed_id, cve_ids_json FROM rss_items WHERE cve_ids_json != '[]'"
        )
        for row in await cur.fetchall():
            fid = int(row["feed_id"])
            for cid in parse_json_list(row["cve_ids_json"]):
                norm = str(cid).strip().upper()
                if norm:
                    by_cve.setdefault(norm, set()).add(fid)
    return {cid: len(fids) for cid, fids in by_cve.items()}


async def get_blog_mentions_map(
    db: Database,
    cve_ids: list[str],
    *,
    max_per_cve: int = 10,
) -> dict[str, dict[str, Any]]:
    """Batch-load blog/advisory article mentions for a list of CVE IDs."""
    targets = {c.strip().upper() for c in cve_ids if c and c.strip()}
    if not targets:
        return {}

    grouped: dict[str, dict[str, Any]] = {
        cid: {"mention_count": 0, "source_count": 0, "_feeds": set(), "mentions": []}
        for cid in targets
    }

    async with db.connect() as conn:
        cur = await conn.execute(
            """
            SELECT i.id, i.feed_id, f.name AS feed_name, f.category AS feed_category,
                   i.title, i.link, i.published_at, i.cve_ids_json
            FROM rss_items i
            JOIN rss_feeds f ON f.id = i.feed_id
            WHERE i.cve_ids_json != '[]'
            ORDER BY COALESCE(i.published_at, i.created_at) DESC, i.id DESC
            """
        )
        for row in await cur.fetchall():
            item_cves = {str(c).strip().upper() for c in parse_json_list(row["cve_ids_json"]) if c}
            matched = targets.intersection(item_cves)
            if not matched:
                continue
            mention = BlogMentionOut(
                id=int(row["id"]),
                feed_id=int(row["feed_id"]),
                feed_name=row["feed_name"],
                feed_category=row["feed_category"],
                title=row["title"],
                link=row["link"] or "",
                published_at=row["published_at"],
            )
            fid = int(row["feed_id"])
            for cid in matched:
                bucket = grouped[cid]
                bucket["mention_count"] += 1
                bucket["_feeds"].add(fid)
                if len(bucket["mentions"]) < max_per_cve:
                    bucket["mentions"].append(mention)

    for bucket in grouped.values():
        bucket["source_count"] = len(bucket.pop("_feeds"))
    return grouped
