"""Tests for Watchlist-scoped Open Queue ('catalog' default) and Baseline Historical Backlog."""

from __future__ import annotations

import httpx
import pytest
import respx

from app.database import utc_now_iso
from app.pollers.cisa_kev import CISA_KEV_URL, poll_cisa_kev
from app.services.matcher import evaluate_vulnerabilities
from app.services.psa_sync import upsert_ticket_link


@pytest.mark.asyncio
async def test_catalog_default_rule_promotion_demotion_and_psa_tracking(api_client):
    client, app = api_client
    db = app.state.db
    now = utc_now_iso()

    # Create a Fortinet watchlist rule first
    rule_resp = await client.post(
        "/api/watchlist",
        json={
            "name": "Fortinet Edge",
            "vendor_keyword": "fortinet",
            "product_keyword": "",
            "min_cvss": 0.0,
            "kev_only": True,
            "enabled": True,
            "channel_ids": [],
        },
    )
    assert rule_resp.status_code == 201
    fortinet_rule_id = rule_resp.json()["id"]

    kev_payload = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-7101",
                "vendorProject": "Fortinet",
                "product": "FortiOS",
                "vulnerabilityName": "Fortinet FortiOS Auth Bypass",
                "shortDescription": "Critical edge flaw.",
                "dateAdded": "2026-12-10",
                "dueDate": "2026-12-24",
                "requiredAction": "Upgrade firmware.",
                "knownRansomwareCampaignUse": "Known",
            },
            {
                "cveID": "CVE-2026-7102",
                "vendorProject": "UnrelatedCo",
                "product": "Widget",
                "vulnerabilityName": "UnrelatedCo Widget Bug",
                "shortDescription": "Does not match watchlist.",
                "dateAdded": "2026-12-10",
                "dueDate": "2026-12-24",
                "requiredAction": "Patch.",
                "knownRansomwareCampaignUse": "Unknown",
            },
            {
                "cveID": "CVE-2026-7103",
                "vendorProject": "Cisco",
                "product": "ASA",
                "vulnerabilityName": "Cisco ASA Flaw",
                "shortDescription": "Unmatched initially.",
                "dateAdded": "2026-12-10",
                "dueDate": "2026-12-24",
                "requiredAction": "Patch.",
                "knownRansomwareCampaignUse": "Unknown",
            },
        ]
    }

    with respx.mock(assert_all_called=True) as mock:
        mock.get(CISA_KEV_URL).mock(return_value=httpx.Response(200, json=kev_payload))
        async with httpx.AsyncClient() as http_client:
            seed_res = await poll_cisa_kev(db, http_client, seed_mode=True)
    assert seed_res["total"] == 3

    v1 = (await client.get("/api/vulnerabilities/CVE-2026-7101")).json()
    v2 = (await client.get("/api/vulnerabilities/CVE-2026-7102")).json()
    v3 = (await client.get("/api/vulnerabilities/CVE-2026-7103")).json()
    assert v1["status"] == "open"
    assert v2["status"] == "catalog"
    assert v3["status"] == "catalog"

    # /api/stats open_kevs and open_tracked only count open (tracked), NOT catalog
    stats = (await client.get("/api/stats")).json()
    assert stats["total_kevs"] == 3
    assert stats["open_kevs"] == 1
    assert stats["open_tracked"] == 1
    assert stats["catalog_vulnerabilities"] == 2

    # Linking a ConnectWise ticket on a catalog CVE promotes it to open automatically
    ch = (
        await client.post(
            "/api/channels",
            json={
                "name": "CW",
                "channel_type": "connectwise",
                "enabled": True,
                "config": {
                    "site_url": "https://cw.example.invalid",
                    "company_id": "msp",
                    "public_key": "p",
                    "private_key": "k",
                    "client_id": "c",
                    "board_name": "SecOps",
                    "company_identifier": "ACME",
                },
            },
        )
    ).json()
    await upsert_ticket_link(db, "CVE-2026-7103", ch["id"], 9901, company_identifier="ACME")
    v3_after_ticket = (await client.get("/api/vulnerabilities/CVE-2026-7103")).json()
    assert v3_after_ticket["status"] == "open"

    # Deleting the Fortinet rule demotes CVE-2026-7101 back to catalog (unticketed),
    # while leaving ticketed CVE-2026-7103 open!
    del_resp = await client.delete(f"/api/watchlist/{fortinet_rule_id}")
    assert del_resp.status_code == 200
    assert (await client.get("/api/vulnerabilities/CVE-2026-7101")).json()["status"] == "catalog"
    assert (await client.get("/api/vulnerabilities/CVE-2026-7103")).json()["status"] == "open"


@pytest.mark.asyncio
async def test_baseline_historical_backlog_preview_and_apply(api_client):
    client, app = api_client
    db = app.state.db
    now = utc_now_iso()

    ch = (
        await client.post(
            "/api/channels",
            json={
                "name": "CW",
                "channel_type": "connectwise",
                "enabled": True,
                "config": {
                    "site_url": "https://cw.example.invalid",
                    "company_id": "msp",
                    "public_key": "p",
                    "private_key": "k",
                    "client_id": "c",
                    "board_name": "SecOps",
                    "company_identifier": "ACME",
                },
            },
        )
    ).json()

    async with db.connect() as conn:
        for cid, kev_date, rules_json in (
            ("CVE-2022-1001", "2022-05-01", '[{"id": 1, "name": "Old KEV"}]'),
            ("CVE-2023-1002", "2023-08-15", '[{"id": 1, "name": "Old Ticketed KEV"}]'),
            ("CVE-2026-1003", "2026-12-10", '[{"id": 1, "name": "Fresh KEV"}]'),
        ):
            await conn.execute(
                """
                INSERT INTO vulnerabilities (
                    cve_id, title, description, vendor, product, cpe_matches_json,
                    cvss_score, severity, is_kev, kev_date_added, source, references_json,
                    published_at, last_modified_at, matched_rules_json, status, created_at, updated_at
                ) VALUES (?, ?, 'Desc', 'Microsoft', 'Windows', '[]', 9.8, 'CRITICAL', 1, ?, 'cisa_kev', '[]',
                          ?, ?, ?, 'open', ?, ?)
                """,
                (cid, cid, kev_date, kev_date, now, rules_json, now, now),
            )
        await conn.commit()

    # Give CVE-2023-1002 an open ConnectWise ticket -> baseline must NOT touch it
    await upsert_ticket_link(db, "CVE-2023-1002", ch["id"], 5501, company_identifier="ACME", remote_closed=False)

    preview = await client.post(
        "/api/vulnerabilities/baseline",
        json={"before_date": "2025-01-01", "target_status": "resolved", "only_unticketed": True, "dry_run": True},
    )
    assert preview.status_code == 200
    assert preview.json()["count"] == 1  # Only CVE-2022-1001

    applied = await client.post(
        "/api/vulnerabilities/baseline",
        json={"before_date": "2025-01-01", "target_status": "resolved", "only_unticketed": True, "dry_run": False},
    )
    assert applied.status_code == 200
    assert applied.json()["updated"] == 1

    assert (await client.get("/api/vulnerabilities/CVE-2022-1001")).json()["status"] == "resolved"
    assert (await client.get("/api/vulnerabilities/CVE-2023-1002")).json()["status"] == "open"
    assert (await client.get("/api/vulnerabilities/CVE-2026-1003")).json()["status"] == "open"
