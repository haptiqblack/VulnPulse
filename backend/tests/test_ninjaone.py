"""Tests for NinjaOne RMM company-level exposure sync and opt-in per-company ConnectWise ticketing."""

from __future__ import annotations

import json

import httpx
import pytest
import respx

from app.database import utc_now_iso
from app.services.dispatcher import dispatch_alerts_for_cves
from app.services.ninjaone import match_cve_to_ninjaone_orgs, sync_ninjaone_inventory


def _cw_cfg(**overrides) -> dict:
    cfg = {
        "site_url": "https://cw.example.invalid",
        "company_id": "mspco",
        "public_key": "pub",
        "private_key": "priv",
        "client_id": "cid",
        "board_name": "SecOps",
        "company_identifier": "MSPInternal",
        "auto_create_mode": "kev_only",
        "max_tickets_per_poll": 10,
        "two_way_sync": True,
    }
    cfg.update(overrides)
    return cfg


async def _seed_kev_vuln(db, cve_id: str, *, vendor: str = "Fortinet", product: str = "FortiClient") -> None:
    now = utc_now_iso()
    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO vulnerabilities (
                cve_id, title, description, vendor, product, cpe_matches_json,
                cvss_score, cvss_vector, severity, epss_score, epss_percentile, epss_updated_at,
                is_kev, kev_date_added, kev_due_date, kev_required_action, kev_known_ransomware,
                source, references_json, published_at, last_modified_at, matched_rules_json,
                status, created_at, updated_at
            ) VALUES (?, ?, 'Critical flaw.', ?, ?, '[]', 9.8, '', 'CRITICAL', 0.85, 0.99, ?,
                      1, '2026-12-10', '2026-12-24', 'Patch immediately', 'Known',
                      'cisa_kev', '[]', ?, ?, '[{"id": 1, "name": "Edge"}]', 'open', ?, ?)
            """,
            (cve_id, f"{vendor} {product} Advisory", vendor, product, now, now, now, now, now),
        )
        await conn.commit()


@pytest.mark.asyncio
async def test_ninjaone_sync_preserves_mappings_and_matches_cve(api_client):
    client, app = api_client
    db = app.state.db

    put_resp = await client.put(
        "/api/integrations/ninjaone",
        json={
            "enabled": True,
            "base_url": "https://app.ninjarmm.example",
            "client_id": "nj-client",
            "client_secret": "nj-secret",
            "sync_interval_minutes": 240,
            "per_company_tickets": False,
            "max_company_tickets_per_cve": 10,
            "fallback_to_internal": True,
        },
    )
    assert put_resp.status_code == 200
    assert put_resp.json()["client_secret"] == "********"

    orgs_payload = [
        {"id": 10, "name": "Acme Corp"},
        {"id": 20, "name": "MSP Internal"},
    ]
    devices_payload = [
        {"id": 1001, "organizationId": 10, "os": {"name": "Microsoft Windows 11 Pro", "buildNumber": "22631"}},
        {"id": 1002, "organizationId": 10, "os": {"name": "Microsoft Windows 11 Pro", "buildNumber": "22631"}},
        {"id": 2001, "organizationId": 20, "os": {"name": "Microsoft Windows Server 2022", "buildNumber": "20348"}},
    ]
    software_payload = {
        "results": [
            {"deviceId": 1001, "publisher": "Fortinet", "name": "FortiClient VPN", "version": "7.2.4"},
            {"deviceId": 1002, "publisher": "Fortinet", "name": "FortiClient VPN", "version": "7.2.4"},
            {"deviceId": 2001, "publisher": "Fortinet", "name": "FortiClient EMS", "version": "7.2.1"},
            {"deviceId": 2001, "publisher": "Microsoft", "name": "Microsoft .NET Framework 4.8", "version": "4.8"},
        ]
    }

    with respx.mock(assert_all_called=True) as mock:
        mock.post("https://app.ninjarmm.example/ws/oauth/token").mock(
            return_value=httpx.Response(200, json={"access_token": "tok-123"})
        )
        mock.get("https://app.ninjarmm.example/v2/organizations").mock(
            return_value=httpx.Response(200, json=orgs_payload)
        )
        mock.get("https://app.ninjarmm.example/v2/devices").mock(
            return_value=httpx.Response(200, json=devices_payload)
        )
        mock.get("https://app.ninjarmm.example/v2/queries/software").mock(
            return_value=httpx.Response(200, json=software_payload)
        )

        async with httpx.AsyncClient() as http_client:
            sync_res = await sync_ninjaone_inventory(db, http_client)

    assert sync_res["orgs"] == 2
    assert sync_res["total_devices"] == 3

    # Map Acme -> ACME, mark MSP Internal as internal
    m1 = await client.put("/api/integrations/ninjaone/orgs/10", json={"cw_company_identifier": "ACME", "is_internal": False})
    m2 = await client.put("/api/integrations/ninjaone/orgs/20", json={"cw_company_identifier": "", "is_internal": True})
    assert m1.status_code == 200 and m2.status_code == 200

    # Re-sync must preserve mappings & internal flags
    with respx.mock(assert_all_called=True) as mock:
        mock.post("https://app.ninjarmm.example/ws/oauth/token").mock(
            return_value=httpx.Response(200, json={"access_token": "tok-123"})
        )
        mock.get("https://app.ninjarmm.example/v2/organizations").mock(
            return_value=httpx.Response(200, json=orgs_payload)
        )
        mock.get("https://app.ninjarmm.example/v2/devices").mock(
            return_value=httpx.Response(200, json=devices_payload)
        )
        mock.get("https://app.ninjarmm.example/v2/queries/software").mock(
            return_value=httpx.Response(200, json=software_payload)
        )
        async with httpx.AsyncClient() as http_client:
            await sync_ninjaone_inventory(db, http_client)

    orgs_res = (await client.get("/api/integrations/ninjaone/orgs")).json()["items"]
    by_id = {o["org_id"]: o for o in orgs_res}
    assert by_id[10]["cw_company_identifier"] == "ACME"
    assert by_id[20]["is_internal"] is True

    # Cross-reference Fortinet FortiClient CVE (matches 2 VPN in Acme + 1 EMS in MSP Internal)
    await _seed_kev_vuln(db, "CVE-2026-9801", vendor="Fortinet", product="FortiClient")
    exp = (await client.get("/api/vulnerabilities/CVE-2026-9801/ninjaone")).json()
    assert exp["enabled"] is True
    assert exp["total_affected_devices"] == 3
    assert len(exp["affected_orgs"]) == 2
    assert exp["affected_orgs"][0]["org_name"] == "Acme Corp"
    assert exp["affected_orgs"][0]["affected_device_count"] == 2

    # Cross-reference .NET CVE (matches only MSP Internal)
    await _seed_kev_vuln(db, "CVE-2026-9804", vendor="Microsoft", product=".NET Framework")
    exp_net = (await client.get("/api/vulnerabilities/CVE-2026-9804/ninjaone")).json()
    assert exp_net["total_affected_devices"] == 1
    assert len(exp_net["affected_orgs"]) == 1
    assert exp_net["affected_orgs"][0]["org_name"] == "MSP Internal"
    assert exp_net["affected_orgs"][0]["is_internal"] is True


@pytest.mark.asyncio
async def test_ninjaone_opt_in_per_company_tickets_and_internal_routing(api_client):
    client, app = api_client
    db = app.state.db
    now = utc_now_iso()

    ch_resp = await client.post(
        "/api/channels",
        json={"name": "SecOps CW", "channel_type": "connectwise", "enabled": True, "config": _cw_cfg()},
    )
    assert ch_resp.status_code == 201
    cw_id = ch_resp.json()["id"]

    await client.put(
        "/api/integrations/ninjaone",
        json={
            "enabled": True,
            "base_url": "https://app.ninjarmm.example",
            "client_id": "nj-client",
            "client_secret": "nj-secret",
            "sync_interval_minutes": 240,
            "per_company_tickets": True,
            "max_company_tickets_per_cve": 2,
            "fallback_to_internal": True,
        },
    )

    async with db.connect() as conn:
        await conn.execute(
            "INSERT INTO ninjaone_orgs (org_id, org_name, device_count, cw_company_identifier, is_internal, updated_at) VALUES (1, 'Acme Corp', 15, 'ACME', 0, ?)",
            (now,),
        )
        await conn.execute(
            "INSERT INTO ninjaone_orgs (org_id, org_name, device_count, cw_company_identifier, is_internal, updated_at) VALUES (2, 'Our MSP HQ', 10, '', 1, ?)",
            (now,),
        )
        await conn.execute(
            "INSERT INTO ninjaone_orgs (org_id, org_name, device_count, cw_company_identifier, is_internal, updated_at) VALUES (3, 'Unmapped Co', 5, '', 0, ?)",
            (now,),
        )
        await conn.execute(
            "INSERT INTO ninjaone_software_agg (org_id, publisher, software_name, version, device_count, updated_at) VALUES (1, 'Fortinet', 'FortiClient', '7.2', 8, ?)",
            (now,),
        )
        await conn.execute(
            "INSERT INTO ninjaone_software_agg (org_id, publisher, software_name, version, device_count, updated_at) VALUES (2, 'Fortinet', 'FortiClient', '7.2', 4, ?)",
            (now,),
        )
        await conn.execute(
            "INSERT INTO ninjaone_software_agg (org_id, publisher, software_name, version, device_count, updated_at) VALUES (3, 'Fortinet', 'FortiClient', '7.2', 3, ?)",
            (now,),
        )
        await conn.commit()

    await _seed_kev_vuln(db, "CVE-2026-9802", vendor="Fortinet", product="FortiClient")
    # Also seed a firewall KEV with 0 NinjaOne device matches to verify fallback_to_internal
    await _seed_kev_vuln(db, "CVE-2026-9803", vendor="Meraki", product="MX Firewall")

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            side_effect=[
                httpx.Response(200, json=[]),
                httpx.Response(200, json=[]),
                httpx.Response(200, json=[]),
            ]
        )
        create_route = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            side_effect=[
                httpx.Response(201, json={"id": 8001, "status": {"name": "New"}}),
                httpx.Response(201, json={"id": 8002, "status": {"name": "New"}}),
                httpx.Response(201, json={"id": 8003, "status": {"name": "New"}}),
            ]
        )
        note_route = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets/8001/notes").mock(
            return_value=httpx.Response(201, json={"id": 1})
        )
        note_route_2 = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets/8002/notes").mock(
            return_value=httpx.Response(201, json={"id": 2})
        )

        async with httpx.AsyncClient() as http_client:
            stats = await dispatch_alerts_for_cves(
                db,
                http_client,
                {
                    "CVE-2026-9802": [{"id": 1, "name": "Fortinet KEV", "channel_ids": [cw_id]}],
                    "CVE-2026-9803": [{"id": 2, "name": "Meraki KEV", "channel_ids": [cw_id]}],
                },
            )

    # CVE-2026-9802 creates 2 tickets (ACME + internal org routed to MSPInternal, skipping unmapped)
    # CVE-2026-9803 falls back to MSPInternal (1 ticket)
    assert create_route.call_count == 3
    assert stats["sent"] == 3
    assert note_route.call_count == 1
    assert note_route_2.call_count == 1

    bodies = [json.loads(c.request.content) for c in create_route.calls]
    assert bodies[0]["company"] == {"identifier": "ACME"}
    assert bodies[1]["company"] == {"identifier": "MSPInternal"}
    assert bodies[2]["company"] == {"identifier": "MSPInternal"}

    note1 = json.loads(note_route.calls[0].request.content)
    assert note1["internalAnalysisFlag"] is True
    assert "~8 of 15 managed device(s)" in note1["text"]
    assert "Acme Corp" in note1["text"]

    # Both company tickets must be stored cleanly under CVE-2026-9802
    v_detail = (await client.get("/api/vulnerabilities/CVE-2026-9802")).json()
    assert len(v_detail["psa_tickets"]) == 2
    assert {t["company_identifier"] for t in v_detail["psa_tickets"]} == {"ACME", "MSPInternal"}
