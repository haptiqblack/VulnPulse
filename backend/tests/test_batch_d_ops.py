"""Batch D tests: NinjaOne pagination & accuracy, SQLite batching, alert retries, and sessions."""

from __future__ import annotations

import json

import httpx
import pytest
import respx

from app.database import utc_now_iso
from app.services.dispatcher import dispatch_alerts_for_cves
from app.services.matcher import evaluate_vulnerabilities
from app.services.ninjaone import match_cve_to_ninjaone_orgs, sync_ninjaone_inventory


@pytest.mark.asyncio
async def test_ninjaone_org_pagination_and_stale_pruning(api_client):
    client, app = api_client
    db = app.state.db
    now = utc_now_iso()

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

    # Pre-seed two stale orgs that are no longer in NinjaOne:
    # org 9001 is unmapped & non-internal -> should be pruned
    # org 9002 is mapped to ConnectWise -> should be kept with device_count = 0
    async with db.connect() as conn:
        await conn.execute(
            "INSERT INTO ninjaone_orgs (org_id, org_name, device_count, cw_company_identifier, is_internal, updated_at) VALUES (9001, 'Stale Unmapped', 4, '', 0, ?)",
            (now,),
        )
        await conn.execute(
            "INSERT INTO ninjaone_orgs (org_id, org_name, device_count, cw_company_identifier, is_internal, updated_at) VALUES (9002, 'Stale Mapped', 7, 'STALECW', 0, ?)",
            (now,),
        )
        await conn.commit()

    page1 = [{"id": i, "name": f"Org {i}"} for i in range(1, 1001)]
    page2 = [{"id": 1001, "name": "Org 1001"}]

    def _org_side_effect(request: httpx.Request) -> httpx.Response:
        after = int(request.url.params.get("after", "0") or 0)
        if after == 0:
            return httpx.Response(200, json=page1)
        return httpx.Response(200, json=page2)

    with respx.mock(assert_all_called=True) as mock:
        mock.post("https://app.ninjarmm.example/ws/oauth/token").mock(
            return_value=httpx.Response(200, json={"access_token": "tok-page"})
        )
        mock.get("https://app.ninjarmm.example/v2/organizations").mock(side_effect=_org_side_effect)
        mock.get("https://app.ninjarmm.example/v2/devices").mock(
            return_value=httpx.Response(
                200,
                json=[{"id": 5001, "organizationId": 1001, "os": {"name": "Windows 11"}}],
            )
        )
        mock.get("https://app.ninjarmm.example/v2/queries/software").mock(
            return_value=httpx.Response(200, json={"results": []})
        )
        async with httpx.AsyncClient() as http_client:
            res = await sync_ninjaone_inventory(db, http_client)

    assert res["orgs"] == 1001
    assert res["truncated"] is False

    async with db.connect() as conn:
        unmapped_row = await (await conn.execute("SELECT * FROM ninjaone_orgs WHERE org_id = 9001")).fetchone()
        mapped_row = await (await conn.execute("SELECT * FROM ninjaone_orgs WHERE org_id = 9002")).fetchone()
        org_1001 = await (await conn.execute("SELECT * FROM ninjaone_orgs WHERE org_id = 1001")).fetchone()

    assert unmapped_row is None
    assert mapped_row is not None
    assert mapped_row["device_count"] == 0
    assert mapped_row["cw_company_identifier"] == "STALECW"
    assert org_1001 is not None and org_1001["device_count"] == 1


@pytest.mark.asyncio
async def test_ninjaone_word_boundary_and_version_summing(db):
    now = utc_now_iso()
    async with db.connect() as conn:
        await conn.execute(
            "INSERT INTO ninjaone_orgs (org_id, org_name, device_count, cw_company_identifier, is_internal, updated_at) VALUES (1, 'Acme', 10, 'ACME', 0, ?)",
            (now,),
        )
        # False-positive substrings: "Knowledge Base" contains "edge", "System BIOS" contains "ios"
        await conn.execute(
            "INSERT INTO ninjaone_software_agg (org_id, publisher, software_name, version, device_count, updated_at) VALUES (1, 'VendorA', 'Knowledge Base Agent', '1.0', 9, ?)",
            (now,),
        )
        await conn.execute(
            "INSERT INTO ninjaone_software_agg (org_id, publisher, software_name, version, device_count, updated_at) VALUES (1, 'VendorB', 'System BIOS Utility', '2.0', 9, ?)",
            (now,),
        )
        # Same software across multiple versions should sum cleanly (4 + 3 = 7, capped at org total 10)
        await conn.execute(
            "INSERT INTO ninjaone_software_agg (org_id, publisher, software_name, version, device_count, updated_at) VALUES (1, 'Microsoft', 'Microsoft Edge', '128.0', 4, ?)",
            (now,),
        )
        await conn.execute(
            "INSERT INTO ninjaone_software_agg (org_id, publisher, software_name, version, device_count, updated_at) VALUES (1, 'Microsoft', 'Microsoft Edge', '129.0', 3, ?)",
            (now,),
        )
        await conn.execute(
            "INSERT INTO ninjaone_software_agg (org_id, publisher, software_name, version, device_count, updated_at) VALUES (1, 'Microsoft', 'Microsoft .NET Framework 4.8', '4.8', 6, ?)",
            (now,),
        )
        await conn.commit()

    edge_hits = await match_cve_to_ninjaone_orgs(db, {"vendor": "Microsoft", "product": "Edge"})
    assert len(edge_hits) == 1
    assert edge_hits[0]["affected_device_count"] == 7
    assert all("Knowledge" not in label for label in edge_hits[0]["matched_software"])

    ios_hits = await match_cve_to_ninjaone_orgs(db, {"vendor": "Apple", "product": "iOS"})
    assert ios_hits == []

    net_hits = await match_cve_to_ninjaone_orgs(db, {"vendor": "Microsoft", "product": ".NET Framework"})
    assert len(net_hits) == 1
    assert net_hits[0]["affected_device_count"] == 6


@pytest.mark.asyncio
async def test_matcher_idempotent_updates_and_rule_change(db):
    now = utc_now_iso()
    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO vulnerabilities (cve_id, source, title, description, vendor, product, severity, status, created_at, updated_at)
            VALUES ('CVE-2026-9901', 'nvd', 'FortiOS Issue', 'Buffer overflow in FortiOS', 'Fortinet', 'FortiOS', 'CRITICAL', 'catalog', ?, ?)
            """,
            (now, now),
        )
        await conn.execute(
            """
            INSERT INTO vulnerabilities (cve_id, source, title, description, vendor, product, severity, status, matched_rules_json, created_at, updated_at)
            VALUES ('CVE-2026-9902', 'nvd', 'Unmatched App', 'Other software', 'Other', 'App', 'LOW', 'catalog', '[]', ?, ?)
            """,
            (now, now),
        )
        await conn.execute(
            """
            INSERT INTO watchlist_rules (name, vendor_keyword, product_keyword, min_cvss, kev_only, enabled, channel_ids_json, created_at, updated_at)
            VALUES ('Fortinet Rule', 'fortinet', '', 0.0, 0, 1, '[]', ?, ?)
            """,
            (now, now),
        )
        await conn.commit()

    first = await evaluate_vulnerabilities(db)
    assert list(first.keys()) == ["CVE-2026-9901"]

    # Second pass should produce identical results without corrupting status or matches
    second = await evaluate_vulnerabilities(db)
    assert list(second.keys()) == ["CVE-2026-9901"]

    async with db.connect() as conn:
        r1 = await (await conn.execute("SELECT status, matched_rules_json FROM vulnerabilities WHERE cve_id = 'CVE-2026-9901'")).fetchone()
        r2 = await (await conn.execute("SELECT status, matched_rules_json FROM vulnerabilities WHERE cve_id = 'CVE-2026-9902'")).fetchone()
    assert r1["status"] == "open"
    assert json.loads(r1["matched_rules_json"])[0]["name"] == "Fortinet Rule"
    assert r2["status"] == "catalog"


@pytest.mark.asyncio
async def test_alert_retry_and_failed_stats(api_client):
    client, app = api_client
    db = app.state.db
    now = utc_now_iso()

    ch_resp = await client.post(
        "/api/channels",
        json={
            "name": "Ops Webhook",
            "channel_type": "webhook",
            "enabled": True,
            "config": {"webhook_url": "https://hooks.example/alert", "timeout_seconds": 5},
        },
    )
    assert ch_resp.status_code == 201
    ch_id = ch_resp.json()["id"]

    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO vulnerabilities (cve_id, source, title, description, vendor, product, cvss_score, severity, status, created_at, updated_at)
            VALUES ('CVE-2026-9950', 'nvd', 'Webhook Failure Test', 'Desc', 'Acme', 'Gateway', 9.1, 'CRITICAL', 'open', ?, ?)
            """,
            (now, now),
        )
        await conn.commit()

    with respx.mock(assert_all_called=True) as mock:
        mock.post("https://hooks.example/alert").mock(
            return_value=httpx.Response(503, text="upstream down")
        )
        async with httpx.AsyncClient() as http_client:
            stats = await dispatch_alerts_for_cves(
                db,
                http_client,
                {"CVE-2026-9950": [{"id": 1, "name": "Acme Rule", "channel_ids": [ch_id]}]},
            )

    assert stats["failed"] == 1

    st_before = (await client.get("/api/stats")).json()
    assert st_before["failed_alerts_24h"] == 1
    assert st_before["failed_alerts_total"] == 1

    hist = (await client.get("/api/alerts?status=failed")).json()
    assert hist["total"] == 1
    failed_id = hist["items"][0]["id"]

    with respx.mock(assert_all_called=True) as mock:
        mock.post("https://hooks.example/alert").mock(
            return_value=httpx.Response(200, json={"ok": True})
        )
        retry_resp = await client.post(f"/api/alerts/{failed_id}/retry")

    assert retry_resp.status_code == 200
    body = retry_resp.json()
    assert body["ok"] is True
    assert body["status"] == "sent"
    assert body["original_alert_id"] == failed_id

    st_after = (await client.get("/api/stats")).json()
    assert st_after["failed_alerts_24h"] == 0
    assert st_after["failed_alerts_total"] == 0

    # Retried row cannot be retried twice
    dup_resp = await client.post(f"/api/alerts/{failed_id}/retry")
    assert dup_resp.status_code == 400


@pytest.mark.asyncio
async def test_session_listing_and_revoke_others(local_api_client):
    client, app = local_api_client

    # Unauthenticated calls must be rejected
    assert (await client.get("/api/auth/sessions")).status_code == 401
    assert (await client.post("/api/auth/sessions/revoke-others")).status_code == 401

    setup_resp = await client.post(
        "/api/auth/setup",
        json={
            "setup_token": app.state.setup_token,
            "username": "admin",
            "password": "VeryStrongPassword123!",
        },
    )
    assert setup_resp.status_code == 200

    # Create a second concurrent session cookie via a second client
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
        headers={"X-Requested-With": "VulnPulse", "User-Agent": "OtherBrowser/1.0"},
    ) as client2:
        login2 = await client2.post(
            "/api/auth/login",
            json={"username": "admin", "password": "VeryStrongPassword123!"},
        )
        assert login2.status_code == 200

        list_resp = await client.get("/api/auth/sessions")
        assert list_resp.status_code == 200
        items = list_resp.json()["items"]
        assert len(items) == 2
        assert sum(1 for s in items if s["is_current"]) == 1
        assert all("token_hash" not in s and len(s["id_prefix"]) == 8 for s in items)

        revoke_resp = await client.post("/api/auth/sessions/revoke-others")
        assert revoke_resp.status_code == 200
        assert revoke_resp.json()["revoked"] == 1

        # Current session still works, second client session is revoked
        after_list = (await client.get("/api/auth/sessions")).json()["items"]
        assert len(after_list) == 1
        assert after_list[0]["is_current"] is True
        assert (await client2.get("/api/stats")).status_code == 401


@pytest.mark.asyncio
async def test_failed_test_alerts_excluded_from_alarm_and_dismiss_endpoints(api_client):
    client, app = api_client
    db = app.state.db
    now = utc_now_iso()

    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO alert_history (
                cve_id, stage, channel_id, channel_name, channel_type,
                rule_names_json, status, detail, created_at
            ) VALUES ('CVE-2026-00001', 'test', NULL, 'Telegram', 'telegram', '["Manual Test Alert"]', 'failed', 'chat not found', ?)
            """,
            (now,),
        )
        cur = await conn.execute(
            """
            INSERT INTO alert_history (
                cve_id, stage, channel_id, channel_name, channel_type,
                rule_names_json, status, detail, created_at
            ) VALUES ('CVE-2026-9991', 'discovered', NULL, 'Ops Hook', 'webhook', '["Rule A"]', 'failed', 'HTTP 502', ?)
            """,
            (now,),
        )
        real_failed_id = int(cur.lastrowid)
        await conn.commit()

    # Manual test alert failure should NOT trigger the 24h alarm; only real delivery failure counts
    st = (await client.get("/api/stats")).json()
    assert st["failed_alerts_24h"] == 1
    assert st["failed_alerts_total"] == 1

    # Single dismiss clears the real failed alert
    d_resp = await client.post(f"/api/alerts/{real_failed_id}/dismiss")
    assert d_resp.status_code == 200
    assert d_resp.json()["status"] == "dismissed"

    # Cannot dismiss a non-failed alert again
    assert (await client.post(f"/api/alerts/{real_failed_id}/dismiss")).status_code == 400

    st_after = (await client.get("/api/stats")).json()
    assert st_after["failed_alerts_24h"] == 0
    assert st_after["failed_alerts_total"] == 0

    # Dismiss-all clears remaining failed test row too
    all_resp = await client.post("/api/alerts/dismiss-failed")
    assert all_resp.status_code == 200
    assert all_resp.json()["dismissed"] == 1
    assert (await client.get("/api/alerts?status=failed")).json()["total"] == 0
