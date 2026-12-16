"""Unit tests for CISA KEV, NVD v2.0, FIRST EPSS, and RSS/Atom pollers."""

from __future__ import annotations

import httpx
import pytest
import respx

from app.database import Database, utc_now_iso
from app.pollers.cisa_kev import CISA_KEV_URL, poll_cisa_kev
from app.pollers.epss import EPSS_API_URL, enrich_epss_backfill, enrich_epss_for_cves
from app.pollers.nvd_cve import NVD_API_URL, poll_nvd_cves
from app.pollers.rss_poller import poll_rss_feeds
from app.utils.rss_parser import parse_feed


@pytest.mark.asyncio
async def test_cisa_kev_seed_and_conditional_304(db: Database):
    kev_payload = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-4001",
                "vendorProject": "Cisco",
                "product": "IOS XE",
                "vulnerabilityName": "Cisco IOS XE Auth Bypass",
                "shortDescription": "Privilege escalation in web UI.",
                "dateAdded": "2026-12-10",
                "dueDate": "2026-12-31",
                "requiredAction": "Apply vendor patch.",
                "knownRansomwareCampaignUse": "Known",
            }
        ]
    }
    now = utc_now_iso()
    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO watchlist_rules (name, vendor_keyword, product_keyword, min_cvss, kev_only, enabled, channel_ids_json, created_at, updated_at)
            VALUES ('All KEVs', '', '', 0, 1, 1, '[]', ?, ?)
            """,
            (now, now),
        )
        await conn.execute(
            """
            INSERT INTO notification_channels (name, channel_type, config_json, enabled, created_at, updated_at)
            VALUES ('Webhook', 'webhook', '{"webhook_url": "https://example.invalid/hook"}', 1, ?, ?)
            """,
            (now, now),
        )
        await conn.commit()

    with respx.mock(assert_all_called=True) as mock:
        mock.get(CISA_KEV_URL).mock(
            side_effect=[
                httpx.Response(200, json=kev_payload, headers={"ETag": '"kev-v1"'}),
                httpx.Response(304),
            ]
        )
        async with httpx.AsyncClient() as client:
            seed_res = await poll_cisa_kev(db, client, seed_mode=True)
            assert seed_res["status"] == "seeded"
            assert seed_res["total"] == 1
            assert seed_res["alerts_sent"] == 0

            # Seeded state must prevent alerts on normal poll when 304 happens
            poll_res = await poll_cisa_kev(db, client, seed_mode=False)
            assert poll_res["status"] == "not_modified"
            assert poll_res["http_status"] == 304

    assert await db.get_setting("kev_seeded") == "true"


@pytest.mark.asyncio
async def test_nvd_poll_and_matched_only_epss_enrichment(db: Database):
    now = utc_now_iso()
    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO watchlist_rules (name, vendor_keyword, product_keyword, min_cvss, kev_only, enabled, channel_ids_json, created_at, updated_at)
            VALUES ('Fortinet Rule', 'fortinet', '', 7.5, 0, 1, '[]', ?, ?)
            """,
            (now, now),
        )
        await conn.commit()

    nvd_payload = {
        "totalResults": 2,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-5001",
                    "published": "2026-12-11T10:00:00.000",
                    "lastModified": "2026-12-12T10:00:00.000",
                    "descriptions": [{"lang": "en", "value": "Buffer overflow in Fortinet FortiOS."}],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "type": "Primary",
                                "cvssData": {
                                    "baseScore": 9.3,
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
                                    "baseSeverity": "CRITICAL",
                                },
                            }
                        ]
                    },
                    "configurations": [
                        {"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:o:fortinet:fortios:7.4.1:*:*:*:*:*:*:*"}]}]}
                    ],
                    "references": [{"url": "https://fortiguard.com/psirt/FG-IR-26-001"}],
                }
            },
            {
                "cve": {
                    "id": "CVE-2026-5002",
                    "published": "2026-12-11T10:00:00.000",
                    "lastModified": "2026-12-12T10:00:00.000",
                    "descriptions": [{"lang": "en", "value": "Minor bug in unrelated widget."}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"type": "Primary", "cvssData": {"baseScore": 4.0, "baseSeverity": "MEDIUM"}}
                        ]
                    },
                    "configurations": [],
                    "references": [],
                }
            },
        ],
    }

    epss_payload = {
        "data": [{"cve": "CVE-2026-5001", "epss": "0.8123", "percentile": "0.9750"}]
    }

    with respx.mock(assert_all_called=True) as mock:
        mock.get(NVD_API_URL).mock(return_value=httpx.Response(200, json=nvd_payload))
        epss_route = mock.get(EPSS_API_URL).mock(return_value=httpx.Response(200, json=epss_payload))

        async with httpx.AsyncClient() as client:
            res = await poll_nvd_cves(db, client, force=True)

        assert res["processed"] == 2
        assert res["matched"] == 1
        assert epss_route.call_count == 1
        assert epss_route.calls[0].request.url.params["cve"] == "CVE-2026-5001"

    async with db.connect() as conn:
        cur = await conn.execute("SELECT epss_score, severity FROM vulnerabilities WHERE cve_id = 'CVE-2026-5001'")
        row = await cur.fetchone()
        assert row["severity"] == "CRITICAL"
        assert pytest.approx(row["epss_score"], 0.001) == 0.8123


def test_rss_and_atom_parser_extracts_cves():
    rss_xml = """<?xml version="1.0"?>
    <rss version="2.0">
      <channel>
        <title>Test Security Feed</title>
        <item>
          <title>Patch Tuesday fixes CVE-2026-1111 and cve-2026-2222</title>
          <link>https://example.com/advisory/1</link>
          <guid>adv-1</guid>
          <pubDate>Fri, 12 Dec 2026 12:00:00 GMT</pubDate>
          <description>&lt;p&gt;Critical update for CVE-2026-1111.&lt;/p&gt;</description>
        </item>
      </channel>
    </rss>"""
    items = parse_feed(rss_xml)
    assert len(items) == 1
    assert items[0].cve_ids == ["CVE-2026-1111", "CVE-2026-2222"]
    assert items[0].published_at == "2026-12-12T12:00:00+00:00"

    atom_xml = """<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <entry>
        <id>tag:example.com,2026:adv-2</id>
        <title>CISA Advisory for CVE-2026-9999</title>
        <link rel="alternate" href="https://example.com/adv-2" />
        <updated>2026-12-12T15:30:00Z</updated>
        <summary>Details on CVE-2026-9999.</summary>
      </entry>
    </feed>"""
    atom_items = parse_feed(atom_xml)
    assert len(atom_items) == 1
    assert atom_items[0].cve_ids == ["CVE-2026-9999"]
    assert atom_items[0].link == "https://example.com/adv-2"


@pytest.mark.asyncio
async def test_rss_poller_etag_skip(db: Database):
    rss_xml = """<rss version="2.0"><channel><item><title>Alert CVE-2026-7777</title><link>https://example.com/1</link><guid>1</guid></item></channel></rss>"""
    async with db.connect() as conn:
        cur = await conn.execute("SELECT id, url FROM rss_feeds ORDER BY id ASC LIMIT 1")
        feed = await cur.fetchone()

    with respx.mock(assert_all_called=True) as mock:
        mock.get(feed["url"]).mock(
            side_effect=[
                httpx.Response(200, text=rss_xml, headers={"ETag": '"rss-1"'}),
                httpx.Response(304),
            ]
        )
        async with httpx.AsyncClient() as client:
            first = await poll_rss_feeds(db, client, feed_id=feed["id"])
            second = await poll_rss_feeds(db, client, feed_id=feed["id"])

    assert first["results"][0]["new_items"] == 1
    assert second["results"][0]["status"] == "not_modified"


@pytest.mark.asyncio
async def test_epss_empty_list_noop(db: Database):
    async with httpx.AsyncClient() as client:
        assert await enrich_epss_for_cves(db, client, []) == 0


@pytest.mark.asyncio
async def test_vendor_blog_silent_first_poll_then_alerts_new_posts(db: Database):
    now = utc_now_iso()
    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO notification_channels (name, channel_type, config_json, enabled, created_at, updated_at)
            VALUES ('Teams Alerts', 'teams', '{"webhook_url": "https://teams.test.invalid/blog"}', 1, ?, ?)
            """,
            (now, now),
        )
        await conn.execute(
            """
            INSERT INTO notification_channels (name, channel_type, config_json, enabled, created_at, updated_at)
            VALUES ('PSA', 'connectwise', '{"site_url": "https://cw.test.invalid"}', 1, ?, ?)
            """,
            (now, now),
        )
        cur = await conn.execute(
            "SELECT id, url FROM rss_feeds WHERE category = 'Vendor Blog' ORDER BY id ASC LIMIT 1"
        )
        blog = await cur.fetchone()
        await conn.commit()

    xml_v1 = """<rss version="2.0"><channel>
      <item><title>Old Research Post</title><link>https://example.com/old</link><guid>old-1</guid><description>Initial post</description></item>
    </channel></rss>"""
    xml_v2 = """<rss version="2.0"><channel>
      <item><title>New Ransomware Campaign CVE-2026-1234</title><link>https://example.com/new</link><guid>new-2</guid><description>Active exploitation analysis.</description></item>
      <item><title>Old Research Post</title><link>https://example.com/old</link><guid>old-1</guid><description>Initial post</description></item>
    </channel></rss>"""

    with respx.mock(assert_all_called=True) as mock:
        mock.get(blog["url"]).mock(
            side_effect=[
                httpx.Response(200, text=xml_v1),
                httpx.Response(200, text=xml_v2),
            ]
        )
        teams_route = mock.post("https://teams.test.invalid/blog").mock(return_value=httpx.Response(202))

        async with httpx.AsyncClient() as client:
            first = await poll_rss_feeds(db, client, feed_id=blog["id"], force=True)
            second = await poll_rss_feeds(db, client, feed_id=blog["id"], force=True)

    # First poll seeds silently; second poll alerts Teams once (and skips ConnectWise PSA)
    assert first["results"][0]["alerts_sent"] == 0
    assert second["results"][0]["alerts_sent"] == 1
    assert teams_route.call_count == 1


@pytest.mark.asyncio
async def test_cisa_kev_enriches_new_kev_cvss_from_nvd_before_matching(db: Database):
    now = utc_now_iso()
    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO watchlist_rules (name, vendor_keyword, product_keyword, min_cvss, kev_only, enabled, channel_ids_json, created_at, updated_at)
            VALUES ('Critical Fortinet KEV', 'fortinet', '', 9.0, 1, 1, '[]', ?, ?)
            """,
            (now, now),
        )
        await conn.execute(
            """
            INSERT INTO notification_channels (name, channel_type, config_json, enabled, created_at, updated_at)
            VALUES ('Webhook', 'webhook', '{"webhook_url": "https://example.invalid/kev-hook"}', 1, ?, ?)
            """,
            (now, now),
        )
        await conn.commit()

    kev_payload = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-6001",
                "vendorProject": "Fortinet",
                "product": "FortiOS",
                "vulnerabilityName": "Fortinet Medium/High KEV",
                "shortDescription": "Authenticated command injection.",
                "dateAdded": "2026-12-13",
                "dueDate": "2026-12-27",
                "requiredAction": "Patch FortiOS.",
                "knownRansomwareCampaignUse": "Unknown",
            },
            {
                "cveID": "CVE-2026-6002",
                "vendorProject": "Fortinet",
                "product": "FortiOS",
                "vulnerabilityName": "Fortinet Critical RCE KEV",
                "shortDescription": "Unauthenticated remote code execution.",
                "dateAdded": "2026-12-13",
                "dueDate": "2026-12-20",
                "requiredAction": "Patch FortiOS immediately.",
                "knownRansomwareCampaignUse": "Known",
            },
        ]
    }

    nvd_6001 = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-6001",
                    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.8, "vectorString": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "baseSeverity": "HIGH"}}]},
                    "configurations": [],
                }
            }
        ]
    }
    nvd_6002 = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-6002",
                    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseSeverity": "CRITICAL"}}]},
                    "configurations": [],
                }
            }
        ]
    }

    with respx.mock(assert_all_called=True) as mock:
        mock.get(CISA_KEV_URL).mock(return_value=httpx.Response(200, json=kev_payload))
        mock.get(NVD_API_URL, params={"cveId": "CVE-2026-6001"}).mock(return_value=httpx.Response(200, json=nvd_6001))
        mock.get(NVD_API_URL, params={"cveId": "CVE-2026-6002"}).mock(return_value=httpx.Response(200, json=nvd_6002))
        mock.get(EPSS_API_URL).mock(
            return_value=httpx.Response(200, json={"data": [{"cve": "CVE-2026-6002", "epss": "0.92", "percentile": "0.99"}]})
        )
        wh_route = mock.post("https://example.invalid/kev-hook").mock(return_value=httpx.Response(200, json={"ok": True}))

        async with httpx.AsyncClient() as client:
            res = await poll_cisa_kev(db, client, seed_mode=False)

    # CVE-2026-6001 (7.8) should be skipped by min_cvss=9.0; CVE-2026-6002 (9.8) should match and alert
    assert res["matched"] == 1
    assert res["dispatch"]["sent"] == 1
    assert wh_route.call_count == 1


@pytest.mark.asyncio
async def test_rss_trending_three_sources_triggers_watchlist_alert(db: Database):
    now = utc_now_iso()
    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO watchlist_rules (
                name, vendor_keyword, product_keyword, min_cvss, kev_only, min_blog_sources,
                enabled, channel_ids_json, created_at, updated_at
            ) VALUES ('Trending 3+', '', '', 0.0, 0, 3, 1, '[]', ?, ?)
            """,
            (now, now),
        )
        await conn.execute(
            """
            INSERT INTO notification_channels (name, channel_type, config_json, enabled, created_at, updated_at)
            VALUES ('Trending Webhook', 'webhook', '{"webhook_url": "https://example.invalid/trend-hook"}', 1, ?, ?)
            """,
            (now, now),
        )
        # Seed 3 feeds with notify_seeded=1, notify_enabled=0 so only the watchlist trending trigger fires
        await conn.execute("UPDATE rss_feeds SET enabled = 0")
        for idx in range(1, 4):
            await conn.execute(
                """
                INSERT INTO rss_feeds (name, url, category, enabled, notify_enabled, notify_seeded, created_at)
                VALUES (?, ?, 'Vendor Blog', 1, 0, 1, ?)
                """,
                (f"Vendor Blog {idx}", f"https://blog{idx}.example.invalid/rss.xml", now),
            )
        cur = await conn.execute("SELECT id FROM rss_feeds WHERE name = 'Vendor Blog 1'")
        f1 = int((await cur.fetchone())["id"])
        cur = await conn.execute("SELECT id FROM rss_feeds WHERE name = 'Vendor Blog 2'")
        f2 = int((await cur.fetchone())["id"])
        # Pre-populate CVE-2026-7777 in 2 feeds already
        for fid in (f1, f2):
            await conn.execute(
                """
                INSERT INTO rss_items (feed_id, guid, title, link, summary, published_at, cve_ids_json, created_at)
                VALUES (?, ?, 'Writeup on CVE-2026-7777', 'https://example.invalid/post', 'Analysis', ?, '["CVE-2026-7777"]', ?)
                """,
                (fid, f"seed-{fid}", now, now),
            )
        await conn.commit()

    xml_empty = "<rss version='2.0'><channel></channel></rss>"
    xml_third = """<rss version="2.0"><channel>
      <item><title>Deep Dive into CVE-2026-7777</title><link>https://blog3.example.invalid/p</link><guid>b3-1</guid><description>Exploit details for CVE-2026-7777.</description></item>
    </channel></rss>"""

    nvd_7777 = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-7777",
                    "descriptions": [{"lang": "en", "value": "Zero-day RCE in Unwatched Appliance."}],
                    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.4, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseSeverity": "CRITICAL"}}]},
                    "configurations": [],
                }
            }
        ]
    }

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://blog1.example.invalid/rss.xml").mock(return_value=httpx.Response(200, text=xml_empty))
        mock.get("https://blog2.example.invalid/rss.xml").mock(return_value=httpx.Response(200, text=xml_empty))
        mock.get("https://blog3.example.invalid/rss.xml").mock(return_value=httpx.Response(200, text=xml_third))
        mock.get(NVD_API_URL, params={"cveId": "CVE-2026-7777"}).mock(return_value=httpx.Response(200, json=nvd_7777))
        mock.get(EPSS_API_URL).mock(
            return_value=httpx.Response(200, json={"data": [{"cve": "CVE-2026-7777", "epss": "0.65", "percentile": "0.95"}]})
        )
        wh_route = mock.post("https://example.invalid/trend-hook").mock(return_value=httpx.Response(200, json={"ok": True}))

        async with httpx.AsyncClient() as client:
            res = await poll_rss_feeds(db, client, force=True)

    assert res["trending_alerts"] == 1
    assert wh_route.call_count == 1


@pytest.mark.asyncio
async def test_epss_backfill_targets_only_open_matched_and_all_kevs(db: Database):
    now = utc_now_iso()
    rows_to_insert = [
        ("CVE-2026-9001", 1, "catalog", "[]"),
        ("CVE-2026-9002", 0, "open", '[{"id": 1, "name": "Rule"}]'),
        ("CVE-2026-9003", 0, "catalog", "[]"),
        ("CVE-2026-9004", 0, "ignored", '[{"id": 1, "name": "Rule"}]'),
    ]
    async with db.connect() as conn:
        for cve_id, is_kev, status, matched_json in rows_to_insert:
            await conn.execute(
                """
                INSERT INTO vulnerabilities (
                    cve_id, title, description, vendor, product, cpe_matches_json,
                    severity, is_kev, source, references_json, matched_rules_json,
                    status, created_at, updated_at
                ) VALUES (?, ?, 'Desc', 'Vendor', 'Prod', '[]', 'HIGH', ?, 'nvd', '[]', ?, ?, ?, ?)
                """,
                (cve_id, cve_id, is_kev, matched_json, status, now, now),
            )
        await conn.commit()

    with respx.mock(assert_all_called=True) as mock:
        epss_route = mock.get(EPSS_API_URL).mock(
            return_value=httpx.Response(
                200,
                json={
                    "data": [
                        {"cve": "CVE-2026-9001", "epss": "0.85", "percentile": "0.97"},
                        {"cve": "CVE-2026-9002", "epss": "0.42", "percentile": "0.81"},
                    ]
                },
            )
        )
        async with httpx.AsyncClient() as client:
            res = await enrich_epss_backfill(db, client)

    assert res == {"status": "ok", "candidates": 2, "enriched": 2}
    assert epss_route.call_count == 1
    queried = set(epss_route.calls[0].request.url.params["cve"].split(","))
    assert queried == {"CVE-2026-9001", "CVE-2026-9002"}

    async with db.connect() as conn:
        cur = await conn.execute(
            "SELECT cve_id, epss_score, epss_percentile FROM vulnerabilities ORDER BY cve_id"
        )
        scores = {r["cve_id"]: (r["epss_score"], r["epss_percentile"]) for r in await cur.fetchall()}

    assert scores["CVE-2026-9001"] == (0.85, 0.97)
    assert scores["CVE-2026-9002"] == (0.42, 0.81)
    assert scores["CVE-2026-9003"] == (None, None)
    assert scores["CVE-2026-9004"] == (None, None)


