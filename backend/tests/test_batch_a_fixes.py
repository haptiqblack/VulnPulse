"""Regression tests for Batch A bug fixes."""

from __future__ import annotations

import json

import httpx
import pytest
import respx

from app.database import utc_now_iso
from app.pollers.cisa_kev import CISA_KEV_URL
from app.services.psa_sync import sync_psa_tickets_to_vulnpulse, upsert_ticket_link
from app.services.scheduler import BackgroundScheduler


def _cw_cfg(**overrides) -> dict:
    cfg = {
        "site_url": "https://cw.example.invalid",
        "company_id": "msp",
        "public_key": "pub",
        "private_key": "priv",
        "client_id": "cid",
        "board_name": "SecOps 'Main'",
        "company_identifier": "MSPInternal",
        "closed_status_name": "Closed",
        "two_way_sync": True,
    }
    cfg.update(overrides)
    return cfg


@pytest.mark.asyncio
async def test_multi_company_ticket_closure_waits_for_last_ticket(api_client):
    client, app = api_client
    db = app.state.db
    now = utc_now_iso()

    ch = (
        await client.post(
            "/api/channels",
            json={"name": "CW", "channel_type": "connectwise", "enabled": True, "config": _cw_cfg()},
        )
    ).json()

    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO vulnerabilities (
                cve_id, title, description, vendor, product, cpe_matches_json,
                cvss_score, severity, is_kev, source, references_json,
                published_at, last_modified_at, matched_rules_json, status, created_at, updated_at
            ) VALUES ('CVE-2026-8101', 'Multi Co KEV', 'Desc', 'Fortinet', 'FortiOS', '[]',
                      9.8, 'CRITICAL', 1, 'cisa_kev', '[]', ?, ?, '[{"id": 1, "name": "Edge"}]', 'open', ?, ?)
            """,
            (now, now, now, now),
        )
        await conn.commit()

    await upsert_ticket_link(db, "CVE-2026-8101", ch["id"], 9001, company_identifier="ACME", remote_closed=False)
    await upsert_ticket_link(db, "CVE-2026-8101", ch["id"], 9002, company_identifier="BETA", remote_closed=False)

    # First poll: ACME ticket #9001 closes while BETA #9002 remains Open -> CVE must stay open!
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            side_effect=[
                httpx.Response(
                    200,
                    json=[
                        {"id": 9001, "status": {"name": "Closed"}, "closedFlag": True},
                        {"id": 9002, "status": {"name": "New"}, "closedFlag": False},
                    ],
                ),
                httpx.Response(
                    200,
                    json=[
                        {"id": 9002, "status": {"name": "Closed"}, "closedFlag": True},
                    ],
                ),
            ]
        )
        async with httpx.AsyncClient() as http_client:
            res1 = await sync_psa_tickets_to_vulnpulse(db, http_client, force=True)
            assert res1["resolved_cves"] == 0
            assert (await client.get("/api/vulnerabilities/CVE-2026-8101")).json()["status"] == "open"

            # Second poll: BETA ticket #9002 closes -> now ALL tickets closed -> CVE resolves once!
            res2 = await sync_psa_tickets_to_vulnpulse(db, http_client, force=True)
            assert res2["resolved_cves"] == 1
            assert (await client.get("/api/vulnerabilities/CVE-2026-8101")).json()["status"] == "resolved"


@pytest.mark.asyncio
async def test_manual_psa_ticket_populates_matched_rules_and_company_identifier(api_client):
    client, app = api_client
    db = app.state.db
    now = utc_now_iso()

    await client.post(
        "/api/channels",
        json={"name": "CW", "channel_type": "connectwise", "enabled": True, "config": _cw_cfg()},
    )
    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO vulnerabilities (
                cve_id, title, description, vendor, product, cpe_matches_json,
                cvss_score, severity, is_kev, source, references_json,
                published_at, last_modified_at, matched_rules_json, status, created_at, updated_at
            ) VALUES ('CVE-2026-8102', 'Matched Rules Test', 'Desc', 'Fortinet', 'FortiOS', '[]',
                      9.8, 'CRITICAL', 1, 'cisa_kev', '[]', ?, ?, '[{"id": 5, "name": "Edge Firewalls"}]', 'open', ?, ?)
            """,
            (now, now, now, now),
        )
        await conn.commit()

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            return_value=httpx.Response(200, json=[])
        )
        create_route = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            return_value=httpx.Response(201, json={"id": 9101, "status": {"name": "New"}})
        )
        resp = await client.post("/api/vulnerabilities/CVE-2026-8102/psa/ticket")

    assert resp.status_code == 200
    body = json.loads(create_route.calls[0].request.content)
    assert "Edge Firewalls" in body["initialDescription"]
    assert "Matched Rules: N/A" not in body["initialDescription"]


@pytest.mark.asyncio
async def test_baseline_ignores_empty_published_at_on_recent_cve(api_client):
    client, app = api_client
    db = app.state.db
    now = utc_now_iso()  # today 2026-12-13

    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO vulnerabilities (
                cve_id, title, description, vendor, product, cpe_matches_json,
                cvss_score, severity, is_kev, kev_date_added, source, references_json,
                published_at, last_modified_at, matched_rules_json, status, created_at, updated_at
            ) VALUES ('CVE-2026-8103', 'Empty Date Check', 'Desc', 'Apple', 'macOS', '[]',
                      8.8, 'HIGH', 0, NULL, 'nvd', '[]', '', ?, '[{"id": 2, "name": "Apple"}]', 'open', ?, ?)
            """,
            (now, now, now),
        )
        await conn.commit()

    preview = await client.post(
        "/api/vulnerabilities/baseline",
        json={"older_than_days": 30, "target_status": "resolved", "dry_run": True},
    )
    assert preview.status_code == 200
    assert preview.json()["count"] == 0


@pytest.mark.asyncio
async def test_audit_logs_route_returns_200(api_client):
    client, _ = api_client
    resp = await client.get("/api/audit-logs?limit=8")
    assert resp.status_code == 200
    assert "items" in resp.json()


@pytest.mark.asyncio
async def test_scheduler_kev_job_uses_seed_mode_until_seeded(db):
    kev_payload = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-8104",
                "vendorProject": "Acme",
                "product": "Edge",
                "vulnerabilityName": "Test",
                "shortDescription": "Test",
                "dateAdded": "2026-12-10",
                "dueDate": "2026-12-24",
                "requiredAction": "Patch.",
                "knownRansomwareCampaignUse": "Unknown",
            }
        ]
    }
    await db.set_setting("auto_seed_on_first_run", "true")
    await db.set_setting("kev_seeded", "false")

    with respx.mock(assert_all_called=True) as mock:
        mock.get(CISA_KEV_URL).mock(return_value=httpx.Response(200, json=kev_payload))
        async with httpx.AsyncClient() as http_client:
            sched = BackgroundScheduler(db, http_client)
            res = await sched.run_job("cisa_kev", force=False)

    assert res["status"] == "seeded"
    assert await db.get_setting("kev_seeded") == "true"
