"""Tests for multi-column vulnerability sorting (asc/desc) and CSV export."""

from __future__ import annotations

import csv
import io
import json

import pytest


async def _seed_vulns(db):
    now = "2026-12-18T12:00:00Z"
    rows = [
        (
            "CVE-2026-9999",
            "Alpha title",
            "Cisco",
            "IOS XE",
            9.8,
            "CRITICAL",
            0.91,
            1,
            "2026-12-01",
            "Known",
            json.dumps([{"id": 1, "name": "Edge"}, {"id": 2, "name": "Network"}]),
            "open",
            "2026-12-10T00:00:00Z",
        ),
        (
            "CVE-2026-10000",
            "=cmd|' /C calc'!A0",
            "Microsoft",
            "Exchange",
            7.5,
            "HIGH",
            0.40,
            1,
            "2026-12-20",
            "Unknown",
            json.dumps([{"id": 3, "name": "Windows"}]),
            "acknowledged",
            "2026-12-15T00:00:00Z",
        ),
        (
            "CVE-2025-1200",
            "Zebra title",
            "Adobe",
            "Acrobat",
            None,
            "UNKNOWN",
            None,
            0,
            None,
            "",
            "[]",
            "resolved",
            "2026-12-05T00:00:00Z",
        ),
        (
            "CVE-2026-500",
            "Beta title",
            "Fortinet",
            "FortiOS",
            8.1,
            "HIGH",
            0.12,
            1,
            None,
            "",
            json.dumps([{"id": 1, "name": "Edge"}, {"id": 2, "name": "Network"}, {"id": 4, "name": "FW"}]),
            "ignored",
            "2026-12-18T00:00:00Z",
        ),
    ]
    async with db.connect() as conn:
        for (
            cve_id,
            title,
            vendor,
            product,
            cvss,
            severity,
            epss,
            is_kev,
            due_date,
            ransomware,
            rules_json,
            status,
            last_mod,
        ) in rows:
            await conn.execute(
                """
                INSERT INTO vulnerabilities (
                    cve_id, title, vendor, product, cvss_score, severity,
                    epss_score, is_kev, kev_due_date, kev_known_ransomware,
                    matched_rules_json, status, published_at, last_modified_at,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cve_id,
                    title,
                    vendor,
                    product,
                    cvss,
                    severity,
                    epss,
                    is_kev,
                    due_date,
                    ransomware,
                    rules_json,
                    status,
                    last_mod,
                    last_mod,
                    now,
                    now,
                ),
            )
        feed_cur = await conn.execute("SELECT id FROM rss_feeds ORDER BY id ASC LIMIT 2")
        feed_ids = [int(r["id"]) for r in await feed_cur.fetchall()]
        if len(feed_ids) >= 2:
            await conn.execute(
                """
                INSERT INTO rss_items (feed_id, guid, title, link, summary, published_at, cve_ids_json, created_at)
                VALUES (?, 'g1', 'Post 1', 'https://example.com/1', '', ?, ?, ?)
                """,
                (feed_ids[0], now, json.dumps(["CVE-2026-10000"]), now),
            )
            await conn.execute(
                """
                INSERT INTO rss_items (feed_id, guid, title, link, summary, published_at, cve_ids_json, created_at)
                VALUES (?, 'g2', 'Post 2', 'https://example.com/2', '', ?, ?, ?)
                """,
                (feed_ids[1], now, json.dumps(["CVE-2026-10000"]), now),
            )
            await conn.execute(
                """
                INSERT INTO rss_items (feed_id, guid, title, link, summary, published_at, cve_ids_json, created_at)
                VALUES (?, 'g3', 'Post 3', 'https://example.com/3', '', ?, ?, ?)
                """,
                (feed_ids[0], now, json.dumps(["CVE-2026-500"]), now),
            )
        await conn.commit()


@pytest.mark.asyncio
async def test_multi_column_sorting_asc_and_desc(api_client):
    client, app = api_client
    await _seed_vulns(app.state.db)

    async def ids(sort: str, sort_dir: str) -> list[str]:
        resp = await client.get(f"/api/vulnerabilities?sort={sort}&sort_dir={sort_dir}")
        assert resp.status_code == 200
        return [item["cve_id"] for item in resp.json()["items"]]

    # Natural numeric CVE ID sorting (10000 > 9999 > 500 > 2025-1200)
    assert await ids("cve_id", "desc") == ["CVE-2026-10000", "CVE-2026-9999", "CVE-2026-500", "CVE-2025-1200"]
    assert await ids("cve_id", "asc") == ["CVE-2025-1200", "CVE-2026-500", "CVE-2026-9999", "CVE-2026-10000"]

    # Vendor / Product alphabetical
    assert await ids("vendor", "asc") == ["CVE-2025-1200", "CVE-2026-9999", "CVE-2026-500", "CVE-2026-10000"]
    assert await ids("vendor", "desc") == ["CVE-2026-10000", "CVE-2026-500", "CVE-2026-9999", "CVE-2025-1200"]

    # CVSS with NULLs last in BOTH directions
    assert await ids("cvss", "desc") == ["CVE-2026-9999", "CVE-2026-500", "CVE-2026-10000", "CVE-2025-1200"]
    assert await ids("cvss", "asc") == ["CVE-2026-10000", "CVE-2026-500", "CVE-2026-9999", "CVE-2025-1200"]

    # EPSS with NULLs last in BOTH directions
    assert await ids("epss", "desc") == ["CVE-2026-9999", "CVE-2026-10000", "CVE-2026-500", "CVE-2025-1200"]
    assert await ids("epss", "asc") == ["CVE-2026-500", "CVE-2026-10000", "CVE-2026-9999", "CVE-2025-1200"]

    # Matched rule count
    assert await ids("rules", "desc") == ["CVE-2026-500", "CVE-2026-9999", "CVE-2026-10000", "CVE-2025-1200"]
    assert await ids("rules", "asc") == ["CVE-2025-1200", "CVE-2026-10000", "CVE-2026-9999", "CVE-2026-500"]

    # Semantic triage status priority (open -> acknowledged -> catalog -> resolved -> ignored)
    assert await ids("status", "asc") == ["CVE-2026-9999", "CVE-2026-10000", "CVE-2025-1200", "CVE-2026-500"]
    assert await ids("status", "desc") == ["CVE-2026-500", "CVE-2025-1200", "CVE-2026-10000", "CVE-2026-9999"]

    # Recent modification date
    assert await ids("recent", "desc") == ["CVE-2026-500", "CVE-2026-10000", "CVE-2026-9999", "CVE-2025-1200"]
    assert await ids("recent", "asc") == ["CVE-2025-1200", "CVE-2026-9999", "CVE-2026-10000", "CVE-2026-500"]

    # KEV due date (KEVs first, NULL due dates last among KEVs)
    assert await ids("kev_due", "asc") == ["CVE-2026-9999", "CVE-2026-10000", "CVE-2026-500", "CVE-2025-1200"]
    assert await ids("kev_due", "desc") == ["CVE-2026-10000", "CVE-2026-9999", "CVE-2026-500", "CVE-2025-1200"]

    # Trending blog mentions (2 sources > 1 source > 0 sources)
    assert await ids("trending", "desc") == ["CVE-2026-10000", "CVE-2026-500", "CVE-2026-9999", "CVE-2025-1200"]
    assert await ids("trending", "asc") == ["CVE-2025-1200", "CVE-2026-9999", "CVE-2026-500", "CVE-2026-10000"]


@pytest.mark.asyncio
async def test_export_csv_honors_filters_sort_and_safe_formulas(api_client):
    client, app = api_client
    await _seed_vulns(app.state.db)

    # Confirm /export is not captured by /{cve_id}
    resp = await client.get("/api/vulnerabilities/export?kev_only=true&sort=cvss&sort_dir=asc")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/csv")
    assert "vulnpulse-vulnerabilities.csv" in resp.headers.get("content-disposition", "")

    parsed = list(csv.DictReader(io.StringIO(resp.text)))
    assert [r["cve_id"] for r in parsed] == ["CVE-2026-10000", "CVE-2026-500", "CVE-2026-9999"]
    # Formula injection neutralized with leading apostrophe
    assert parsed[0]["title"] == "'=cmd|' /C calc'!A0"

    # Detail route still works cleanly
    detail = await client.get("/api/vulnerabilities/CVE-2026-9999")
    assert detail.status_code == 200
    assert detail.json()["cve_id"] == "CVE-2026-9999"


@pytest.mark.asyncio
async def test_feeds_exclude_category_separates_vendor_blogs(api_client):
    client, app = api_client
    async with app.state.db.connect() as conn:
        now = "2026-12-18T12:00:00Z"
        cur = await conn.execute(
            "SELECT id, category FROM rss_feeds ORDER BY id ASC"
        )
        rows = await cur.fetchall()
        blog_feed = next(r for r in rows if r["category"] == "Vendor Blog")
        adv_feed = next(r for r in rows if r["category"] != "Vendor Blog")
        await conn.execute(
            "INSERT INTO rss_items (feed_id, guid, title, link, summary, published_at, cve_ids_json, created_at) "
            "VALUES (?, 'bg1', 'Blog Post', 'https://example.com/blog', '', ?, '[]', ?)",
            (blog_feed["id"], now, now),
        )
        await conn.execute(
            "INSERT INTO rss_items (feed_id, guid, title, link, summary, published_at, cve_ids_json, created_at) "
            "VALUES (?, 'ad1', 'Advisory Post', 'https://example.com/adv', '', ?, '[]', ?)",
            (adv_feed["id"], now, now),
        )
        await conn.commit()

    feeds_resp = await client.get("/api/feeds?exclude_category=Vendor%20Blog")
    assert feeds_resp.status_code == 200
    feed_cats = {f["category"] for f in feeds_resp.json()}
    assert "Vendor Blog" not in feed_cats
    assert len(feeds_resp.json()) >= 1

    items_resp = await client.get("/api/feeds/items?exclude_category=Vendor%20Blog")
    assert items_resp.status_code == 200
    titles = [it["title"] for it in items_resp.json()["items"]]
    assert "Advisory Post" in titles
    assert "Blog Post" not in titles


@pytest.mark.asyncio
async def test_status_sort_places_catalog_between_acknowledged_and_resolved(api_client):
    client, app = api_client
    await _seed_vulns(app.state.db)
    async with app.state.db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO vulnerabilities (
                cve_id, title, status, created_at, updated_at, last_modified_at
            ) VALUES ('CVE-2026-2000', 'Catalog item', 'catalog', '2026-12-18T00:00:00Z', '2026-12-18T00:00:00Z', '2026-12-12T00:00:00Z')
            """
        )
        await conn.commit()

    resp = await client.get("/api/vulnerabilities?sort=status&sort_dir=asc")
    assert resp.status_code == 200
    assert [it["status"] for it in resp.json()["items"]] == [
        "open",
        "acknowledged",
        "catalog",
        "resolved",
        "ignored",
    ]
    cat_only = await client.get("/api/vulnerabilities?status=catalog")
    assert cat_only.status_code == 200
    assert [it["cve_id"] for it in cat_only.json()["items"]] == ["CVE-2026-2000"]
