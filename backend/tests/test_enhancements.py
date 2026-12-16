"""Tests for KEV/preset filters, blog urgency signals, analytics trends, and custom vendor logos."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.database import Database, utc_now_iso

# Valid 1x1 PNG binary
_SAMPLE_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)


async def _insert_vuln(
    db,
    cve_id: str,
    *,
    is_kev: bool = False,
    kev_date_added: str | None = None,
    kev_known_ransomware: str = "",
    cvss_score: float = 7.5,
    severity: str = "HIGH",
    epss_score: float = 0.1,
    published_at: str | None = None,
    status: str = "open",
) -> None:
    now = utc_now_iso()
    pub = published_at or now
    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO vulnerabilities (
                cve_id, title, description, vendor, product, cpe_matches_json,
                cvss_score, cvss_vector, severity, epss_score, epss_percentile, epss_updated_at,
                is_kev, kev_date_added, kev_due_date, kev_required_action, kev_known_ransomware,
                source, references_json, published_at, last_modified_at, matched_rules_json,
                status, created_at, updated_at
            ) VALUES (?, ?, 'Description', 'Microsoft', 'Exchange', '[]', ?, 'CVSS:3.1', ?, ?, 0.9, ?,
                      ?, ?, '2026-12-30', 'Patch now', ?, 'nvd', '[]', ?, ?, '[{"id": 1, "name": "Core"}]',
                      ?, ?, ?)
            """,
            (
                cve_id,
                f"Advisory {cve_id}",
                cvss_score,
                severity,
                epss_score,
                now,
                1 if is_kev else 0,
                kev_date_added,
                kev_known_ransomware,
                pub,
                pub,
                status,
                now,
                now,
            ),
        )
        await conn.commit()


async def _insert_rss_item(db, feed_id: int, guid: str, title: str, cve_ids: list[str]) -> None:
    now = utc_now_iso()
    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO rss_items (feed_id, guid, title, link, summary, published_at, cve_ids_json, created_at)
            VALUES (?, ?, ?, 'https://example.com/post', 'Summary', ?, ?, ?)
            """,
            (feed_id, guid, title, now, json.dumps(cve_ids), now),
        )
        await conn.commit()


@pytest.mark.asyncio
async def test_filters_and_blog_urgency_sorting(api_client):
    client, app = api_client
    await _insert_vuln(
        app.state.db,
        "CVE-2026-1001",
        is_kev=True,
        kev_date_added="2026-11-15",
        kev_known_ransomware="Known",
        cvss_score=9.8,
        severity="CRITICAL",
        epss_score=0.88,
    )
    await _insert_vuln(
        app.state.db,
        "CVE-2026-1002",
        is_kev=False,
        cvss_score=8.1,
        severity="HIGH",
        epss_score=0.45,
    )
    await _insert_vuln(
        app.state.db,
        "CVE-2026-1003",
        is_kev=True,
        kev_date_added="2026-10-05",
        kev_known_ransomware="Unknown",
        cvss_score=9.1,
        severity="CRITICAL",
        epss_score=0.25,
    )

    feeds_resp = await client.get("/api/feeds?category=Vendor%20Blog")
    blogs = feeds_resp.json()
    assert len(blogs) >= 2

    # Mention CVE-2026-1002 across 2 distinct vendor blogs (Trending = 2 sources)
    # and CVE-2026-1001 in 1 vendor blog
    await _insert_rss_item(app.state.db, blogs[0]["id"], "post-1", "Sophos analysis of CVE-2026-1002", ["CVE-2026-1002"])
    await _insert_rss_item(app.state.db, blogs[1]["id"], "post-2", "Huntress detection for CVE-2026-1002", ["CVE-2026-1002"])
    await _insert_rss_item(app.state.db, blogs[0]["id"], "post-3", "Sophos note on CVE-2026-1001", ["CVE-2026-1001"])

    kev_rw = await client.get("/api/vulnerabilities?kev_only=true&ransomware_only=true")
    assert kev_rw.status_code == 200
    assert [v["cve_id"] for v in kev_rw.json()["items"]] == ["CVE-2026-1001"]

    high_epss = await client.get("/api/vulnerabilities?min_cvss=9.0&min_epss=0.5")
    assert [v["cve_id"] for v in high_epss.json()["items"]] == ["CVE-2026-1001"]

    trending = await client.get("/api/vulnerabilities?min_blog_mentions=1&sort=trending")
    items = trending.json()["items"]
    assert [v["cve_id"] for v in items] == ["CVE-2026-1002", "CVE-2026-1001"]
    assert items[0]["blog_source_count"] == 2
    assert items[0]["blog_mention_count"] == 2
    assert items[1]["blog_source_count"] == 1

    detail = await client.get("/api/vulnerabilities/CVE-2026-1002")
    assert detail.status_code == 200
    assert detail.json()["blog_source_count"] == 2
    assert len(detail.json()["blog_mentions"]) == 2


@pytest.mark.asyncio
async def test_analytics_trends_endpoint(api_client):
    client, app = api_client
    cur_ym = datetime.now(timezone.utc).strftime("%Y-%m")
    cur_yr = cur_ym[:4]

    await _insert_vuln(
        app.state.db,
        "CVE-2026-2001",
        is_kev=True,
        kev_date_added=f"{cur_ym}-05",
        published_at=f"{cur_ym}-05T00:00:00+00:00",
    )
    await _insert_vuln(
        app.state.db,
        "CVE-2025-2002",
        is_kev=True,
        kev_date_added="2025-06-12",
        published_at="2025-06-12T00:00:00+00:00",
    )
    await _insert_vuln(
        app.state.db,
        "CVE-2026-2003",
        is_kev=False,
        published_at=f"{cur_ym}-10T00:00:00+00:00",
    )

    resp = await client.get("/api/analytics/trends")
    assert resp.status_code == 200
    data = resp.json()

    assert len(data["kevs_monthly"]) == 12
    assert len(data["cves_monthly"]) == 12
    assert data["kevs_monthly"][-1]["period"] == cur_ym
    assert data["kevs_monthly"][-1]["count"] == 1
    assert data["cves_monthly"][-1]["count"] == 2

    kev_years = {row["period"]: row["count"] for row in data["kevs_yearly"]}
    assert kev_years["2025"] == 1
    assert kev_years[cur_yr] == 1


@pytest.mark.asyncio
async def test_custom_vendor_logo_upload_validation_and_reset(api_client):
    client, _ = api_client
    feeds = (await client.get("/api/feeds?category=Vendor%20Blog")).json()
    feed_id = feeds[0]["id"]
    assert feeds[0]["has_custom_icon"] is False

    # Reject SVG (XSS risk)
    svg_b64 = base64.b64encode(b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>").decode("ascii")
    bad_svg = await client.post(
        f"/api/feeds/{feed_id}/icon",
        json={"image_base64": f"data:image/svg+xml;base64,{svg_b64}"},
    )
    assert bad_svg.status_code == 400

    # Reject oversized image (> 256 KB)
    big_png = b"\x89PNG\r\n\x1a\n" + (b"A" * (260 * 1024))
    bad_size = await client.post(
        f"/api/feeds/{feed_id}/icon",
        json={"image_base64": base64.b64encode(big_png).decode("ascii")},
    )
    assert bad_size.status_code == 400

    # Valid PNG upload works and is served immediately by GET /api/feeds/{id}/icon
    png_data_url = f"data:image/png;base64,{base64.b64encode(_SAMPLE_PNG).decode('ascii')}"
    ok_up = await client.post(f"/api/feeds/{feed_id}/icon", json={"image_base64": png_data_url})
    assert ok_up.status_code == 200
    assert ok_up.json()["has_custom_icon"] is True
    assert ok_up.json()["icon_version"].startswith("c")

    feeds_after = (await client.get("/api/feeds?category=Vendor%20Blog")).json()
    assert feeds_after[0]["has_custom_icon"] is True
    assert feeds_after[0]["icon_version"].startswith("c")

    get_icon = await client.get(f"/api/feeds/{feed_id}/icon")
    assert get_icon.status_code == 200
    assert get_icon.headers["content-type"].startswith("image/png")
    assert "no-store" in get_icon.headers["cache-control"]
    assert get_icon.content == _SAMPLE_PNG

    reset = await client.delete(f"/api/feeds/{feed_id}/icon")
    assert reset.status_code == 200
    assert reset.json()["removed"] is True
    assert reset.json()["icon_version"] == ""

    feeds_reset = (await client.get("/api/feeds?category=Vendor%20Blog")).json()
    assert feeds_reset[0]["has_custom_icon"] is False
    assert feeds_reset[0]["icon_version"] == ""


@pytest.mark.asyncio
async def test_bundled_vendor_icon_served_and_overridable(api_client):
    client, _ = api_client
    blogs = (await client.get("/api/feeds?category=Vendor%20Blog")).json()
    crowdstrike = next(b for b in blogs if b["name"] == "CrowdStrike Blog")
    feed_id = crowdstrike["id"]
    assert crowdstrike["has_custom_icon"] is False

    bundled_path = (
        Path(__file__).resolve().parent.parent
        / "app"
        / "assets"
        / "vendor_icons"
        / "www.crowdstrike.com.png"
    )
    bundled_bytes = bundled_path.read_bytes()

    get_bundled = await client.get(f"/api/feeds/{feed_id}/icon")
    assert get_bundled.status_code == 200
    assert get_bundled.headers["content-type"].startswith("image/png")
    assert get_bundled.content == bundled_bytes

    png_data_url = f"data:image/png;base64,{base64.b64encode(_SAMPLE_PNG).decode('ascii')}"
    ok_up = await client.post(f"/api/feeds/{feed_id}/icon", json={"image_base64": png_data_url})
    assert ok_up.status_code == 200
    assert ok_up.json()["has_custom_icon"] is True

    get_override = await client.get(f"/api/feeds/{feed_id}/icon")
    assert get_override.status_code == 200
    assert get_override.content == _SAMPLE_PNG

    reset = await client.delete(f"/api/feeds/{feed_id}/icon")
    assert reset.status_code == 200
    assert reset.json()["removed"] is True

    get_restored = await client.get(f"/api/feeds/{feed_id}/icon")
    assert get_restored.status_code == 200
    assert get_restored.content == bundled_bytes


@pytest.mark.asyncio
async def test_vendor_blogs_v2_upgrade_seeds_missing_feeds(test_config):
    db = Database(test_config.db_path)
    await db.init(test_config)

    # Simulate an existing pre-upgrade DB that had only the original 6 feeds and vendor_blogs_seeded = 'true'
    async with db.connect() as conn:
        await conn.execute("DELETE FROM rss_feeds WHERE id > 6")
        await conn.execute("DELETE FROM app_settings WHERE key = 'vendor_blogs_v2_seeded'")
        await conn.commit()
        count_before = (await (await conn.execute("SELECT COUNT(*) FROM rss_feeds")).fetchone())[0]
    assert count_before == 6

    await db.init(test_config)

    async with db.connect() as conn:
        rows = await (await conn.execute("SELECT name, category, notify_enabled FROM rss_feeds ORDER BY id")).fetchall()
        flag = await (await conn.execute("SELECT value FROM app_settings WHERE key = 'vendor_blogs_v2_seeded'")).fetchone()
    assert len(rows) == 16
    names = {r["name"] for r in rows}
    assert "FortiGuard Labs" in names
    assert "WatchTowr Labs" in names
    assert "The Hacker News" in names
    assert flag is not None and flag["value"] == "true"
