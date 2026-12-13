"""Tests for ConnectWise PSA two-way status sync and ticket classification fields."""

from __future__ import annotations

import json

import httpx
import pytest
import respx

from app.database import utc_now_iso
from app.models import AlertPayload
from app.notifiers.connectwise import ConnectWiseNotifier
from app.services.psa_sync import sync_psa_tickets_to_vulnpulse, upsert_ticket_link


def _cw_config(**overrides) -> dict:
    cfg = {
        "site_url": "https://cw.example.invalid",
        "company_id": "mspco",
        "public_key": "pub123",
        "private_key": "priv456",
        "client_id": "client-uuid",
        "board_name": "Security Triage",
        "company_identifier": "ACME",
        "priority_name": "Priority 2 - High",
        "type_name": "Security",
        "subtype_name": "Vulnerability",
        "item_name": "CVE Alert",
        "closed_status_name": "Closed",
        "acknowledged_status_name": "In Progress",
        "two_way_sync": True,
    }
    cfg.update(overrides)
    return cfg


def _sample_alert(cve_id: str = "CVE-2026-9001") -> AlertPayload:
    return AlertPayload(
        cve_id=cve_id,
        title="Remote Code Execution in Edge Appliance",
        description="Critical RCE vulnerability.",
        vendor="Fortinet",
        product="FortiOS",
        cvss_score=9.8,
        severity="CRITICAL",
        epss_score=0.85,
        epss_percentile=0.98,
        is_kev=True,
        kev_due_date="2026-12-30",
        kev_required_action="Upgrade firmware immediately.",
        kev_known_ransomware="Known",
        stage="kev_upgraded",
        matched_rules=["Edge Firewalls"],
        references=["https://example.com/advisory"],
        public_url="https://vulnpulse.local",
        published_at="2026-12-12T00:00:00+00:00",
    )


async def _seed_vuln(db, cve_id: str, status: str = "open") -> None:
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
            ) VALUES (?, ?, ?, ?, ?, '[]', 9.8, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'CRITICAL',
                      0.82, 0.97, ?, 1, '2026-12-01', '2026-12-20', 'Patch now', 'Known',
                      'cisa_kev', '["https://example.com/adv"]', ?, ?, '[{"id": 1, "name": "Edge Firewalls"}]',
                      ?, ?, ?)
            """,
            (
                cve_id,
                f"Test Advisory for {cve_id}",
                "Unauthenticated vulnerability description.",
                "Fortinet",
                "FortiOS",
                now,
                now,
                now,
                status,
                now,
                now,
            ),
        )
        await conn.commit()


@pytest.mark.asyncio
async def test_connectwise_type_subtype_item_only_when_configured():
    notifier = ConnectWiseNotifier()
    payload = _sample_alert("CVE-2026-9010")

    with respx.mock(assert_all_called=True) as mock:
        search_route = mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            side_effect=[httpx.Response(200, json=[]), httpx.Response(200, json=[])]
        )
        create_route = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            side_effect=[
                httpx.Response(201, json={"id": 4512, "status": {"name": "New"}}),
                httpx.Response(201, json={"id": 4513, "status": {"name": "New"}}),
            ]
        )

        async with httpx.AsyncClient() as client:
            res_full = await notifier.send_alert(client, _cw_config(), payload)
            res_blank = await notifier.send_alert(
                client,
                _cw_config(type_name="", subtype_name="", item_name=""),
                payload,
            )

    assert search_route.call_count == 2
    assert res_full.ok is True
    assert res_full.external_id == 4512
    assert res_full.external_status == "New"
    assert "service_recid=4512" in res_full.external_url

    body_full = json.loads(create_route.calls[0].request.content)
    assert body_full["type"] == {"name": "Security"}
    assert body_full["subType"] == {"name": "Vulnerability"}
    assert body_full["item"] == {"name": "CVE Alert"}

    assert res_blank.ok is True
    assert res_blank.external_id == 4513
    body_blank = json.loads(create_route.calls[1].request.content)
    assert "type" not in body_blank
    assert "subType" not in body_blank
    assert "item" not in body_blank


@pytest.mark.asyncio
async def test_manual_ticket_and_outbound_sync_closes_without_reopen(api_client):
    client, app = api_client
    await _seed_vuln(app.state.db, "CVE-2026-9001", status="open")
    await _seed_vuln(app.state.db, "CVE-2026-9002", status="open")

    ch_resp = await client.post(
        "/api/channels",
        json={"name": "Main ConnectWise", "channel_type": "connectwise", "enabled": True, "config": _cw_config()},
    )
    assert ch_resp.status_code == 201
    channel_id = ch_resp.json()["id"]

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            return_value=httpx.Response(200, json=[])
        )
        create_route = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            return_value=httpx.Response(201, json={"id": 7001, "status": {"name": "New"}})
        )

        manual_resp = await client.post("/api/vulnerabilities/CVE-2026-9001/psa/ticket")
        assert manual_resp.status_code == 200
        vuln_data = manual_resp.json()["vulnerability"]
        assert len(vuln_data["psa_tickets"]) == 1
        assert vuln_data["psa_tickets"][0]["ticket_id"] == 7001
        assert create_route.call_count == 1

    # Link second ticket directly for resolved test
    await upsert_ticket_link(
        app.state.db,
        "CVE-2026-9002",
        channel_id,
        7002,
        ticket_url="https://cw.example.invalid/v4_6_release/services/system_io/Service/fv_sr100_request.rails?service_recid=7002",
        remote_status="New",
        remote_closed=False,
    )

    with respx.mock(assert_all_called=True) as mock:
        patch_7001 = mock.patch("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets/7001").mock(
            return_value=httpx.Response(200, json={"id": 7001, "status": {"name": "Closed"}, "closedFlag": True})
        )
        note_7001 = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets/7001/notes").mock(
            return_value=httpx.Response(201, json={"id": 11})
        )
        patch_7002 = mock.patch("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets/7002").mock(
            return_value=httpx.Response(200, json={"id": 7002, "status": {"name": "Closed"}, "closedFlag": True})
        )
        note_7002 = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets/7002/notes").mock(
            return_value=httpx.Response(201, json={"id": 12})
        )

        # Marking ignored closes ticket and posts internal note indicating ignored / not applicable
        ign_resp = await client.patch("/api/vulnerabilities/CVE-2026-9001/status", json={"status": "ignored"})
        assert ign_resp.status_code == 200
        assert ign_resp.json()["psa_tickets"][0]["remote_closed"] is True

        # Marking resolved closes second ticket and posts internal resolved note
        res_resp = await client.patch("/api/vulnerabilities/CVE-2026-9002/status", json={"status": "resolved"})
        assert res_resp.status_code == 200
        assert res_resp.json()["psa_tickets"][0]["remote_closed"] is True

        # Setting back to open MUST NOT call ConnectWise to reopen tickets
        reopen_1 = await client.patch("/api/vulnerabilities/CVE-2026-9001/status", json={"status": "open"})
        reopen_2 = await client.patch("/api/vulnerabilities/CVE-2026-9002/status", json={"status": "open"})
        assert reopen_1.status_code == 200 and reopen_2.status_code == 200

    assert patch_7001.call_count == 1
    assert json.loads(patch_7001.calls[0].request.content) == [
        {"op": "replace", "path": "status", "value": {"name": "Closed"}}
    ]
    ign_note = json.loads(note_7001.calls[0].request.content)
    assert ign_note["internalAnalysisFlag"] is True
    assert "IGNORED / NOT APPLICABLE" in ign_note["text"]

    assert patch_7002.call_count == 1
    res_note = json.loads(note_7002.calls[0].request.content)
    assert res_note["internalAnalysisFlag"] is True
    assert "RESOLVED" in res_note["text"]


@pytest.mark.asyncio
async def test_inbound_sync_resolves_open_cve_and_never_reopens_closed_cve(api_client):
    client, app = api_client
    await _seed_vuln(app.state.db, "CVE-2026-9101", status="open")
    await _seed_vuln(app.state.db, "CVE-2026-9102", status="ignored")

    ch_resp = await client.post(
        "/api/channels",
        json={"name": "Inbound CW", "channel_type": "connectwise", "enabled": True, "config": _cw_config()},
    )
    assert ch_resp.status_code == 201
    channel_id = ch_resp.json()["id"]

    await upsert_ticket_link(app.state.db, "CVE-2026-9101", channel_id, 8101, remote_status="New", remote_closed=False)
    await upsert_ticket_link(app.state.db, "CVE-2026-9102", channel_id, 8102, remote_status="New", remote_closed=False)

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {"id": 8101, "status": {"name": "Closed"}, "closedFlag": True},
                    {"id": 8102, "status": {"name": "In Progress"}, "closedFlag": False},
                ],
            )
        )

        sync_out = await sync_psa_tickets_to_vulnpulse(app.state.db, app.state.http_client)

    assert sync_out["checked"] == 2
    assert sync_out["resolved_cves"] == 1

    v1 = await client.get("/api/vulnerabilities/CVE-2026-9101")
    v2 = await client.get("/api/vulnerabilities/CVE-2026-9102")
    assert v1.json()["status"] == "resolved"
    assert v1.json()["psa_tickets"][0]["remote_closed"] is True
    # Ignored CVE in VulnPulse stays ignored even if CW ticket shows open
    assert v2.json()["status"] == "ignored"


@pytest.mark.asyncio
async def test_settings_psa_sync_interval(api_client):
    client, _ = api_client
    get_initial = await client.get("/api/settings")
    assert get_initial.status_code == 200
    assert get_initial.json()["psa_sync_interval_minutes"] == 5

    upd = await client.put("/api/settings", json={"psa_sync_interval_minutes": 10})
    assert upd.status_code == 200
    assert upd.json()["psa_sync_interval_minutes"] == 10

    get_after = await client.get("/api/settings")
    assert get_after.json()["psa_sync_interval_minutes"] == 10


@pytest.mark.asyncio
async def test_connectwise_options_and_secret_merge(api_client):
    from app.notifiers.base import MASK_SENTINEL

    client, _ = api_client
    ch_resp = await client.post(
        "/api/channels",
        json={"name": "Options CW", "channel_type": "connectwise", "enabled": True, "config": _cw_config()},
    )
    assert ch_resp.status_code == 201
    ch = ch_resp.json()
    channel_id = ch["id"]

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/boards").mock(
            return_value=httpx.Response(200, json=[{"id": 12, "name": "Security Triage"}])
        )
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/priorities").mock(
            return_value=httpx.Response(200, json=[{"id": 1, "name": "Priority 1 - Critical"}])
        )
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/boards/12/statuses").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {"id": 1, "name": "New", "closedStatus": False},
                    {"id": 2, "name": "Closed", "closedStatus": True},
                ],
            )
        )
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/boards/12/types").mock(
            return_value=httpx.Response(200, json=[{"id": 5, "name": "Security"}])
        )
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/boards/12/subtypes").mock(
            return_value=httpx.Response(200, json=[{"id": 6, "name": "Vulnerability"}])
        )
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/boards/12/items").mock(
            return_value=httpx.Response(200, json=[{"id": 7, "name": "CVE Alert"}])
        )

        opt_resp = await client.post(
            "/api/channels/connectwise/options",
            json={
                "channel_id": channel_id,
                "config": {**ch["config"], "private_key": MASK_SENTINEL},
                "board_name": "Security Triage",
            },
        )
        assert opt_resp.status_code == 200
        body = opt_resp.json()
        assert body["boards"] == ["Security Triage"]
        assert body["priorities"] == ["Priority 1 - Critical"]
        assert body["closed_statuses"] == ["Closed"]
        assert body["types"] == ["Security"]
        assert body["subtypes"] == ["Vulnerability"]
        assert body["items"] == ["CVE Alert"]

    # Changing site_url without re-entering private_key must be rejected
    bad_resp = await client.post(
        "/api/channels/connectwise/options",
        json={
            "channel_id": channel_id,
            "config": {**ch["config"], "site_url": "https://other-cw.example.invalid", "private_key": MASK_SENTINEL},
        },
    )
    assert bad_resp.status_code == 400


@pytest.mark.asyncio
async def test_sync_toggles_and_triage_reason_note(api_client):
    client, app = api_client
    await _seed_vuln(app.state.db, "CVE-2026-9201", status="open")
    await _seed_vuln(app.state.db, "CVE-2026-9202", status="open")
    await _seed_vuln(app.state.db, "CVE-2026-9203", status="open")

    # Channel 1: custom reason note test
    ch1_resp = await client.post(
        "/api/channels",
        json={"name": "Reason CW", "channel_type": "connectwise", "enabled": True, "config": _cw_config()},
    )
    ch1_id = ch1_resp.json()["id"]
    await upsert_ticket_link(app.state.db, "CVE-2026-9201", ch1_id, 9201, remote_status="New", remote_closed=False)

    with respx.mock(assert_all_called=True) as mock:
        mock.patch("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets/9201").mock(
            return_value=httpx.Response(200, json={"id": 9201, "status": {"name": "Closed"}, "closedFlag": True})
        )
        note_9201 = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets/9201/notes").mock(
            return_value=httpx.Response(201, json={"id": 21})
        )
        r1 = await client.patch(
            "/api/vulnerabilities/CVE-2026-9201/status",
            json={"status": "resolved", "reason": "Mitigated via WAF rule"},
        )
        assert r1.status_code == 200

    assert "Reason: Mitigated via WAF rule" in json.loads(note_9201.calls[0].request.content)["text"]

    # Update Channel 1 to disable close_on_ignored & post_internal_notes for CVEs 9202 and 9203
    await client.put(
        f"/api/channels/{ch1_id}",
        json={"config": _cw_config(close_on_ignored=False, post_internal_notes=False)},
    )
    await upsert_ticket_link(app.state.db, "CVE-2026-9202", ch1_id, 9202, remote_status="New", remote_closed=False)
    await upsert_ticket_link(app.state.db, "CVE-2026-9203", ch1_id, 9203, remote_status="New", remote_closed=False)

    with respx.mock(assert_all_called=True) as mock:
        # Ignored must NOT touch ConnectWise when close_on_ignored=False
        ign = await client.patch("/api/vulnerabilities/CVE-2026-9202/status", json={"status": "ignored"})
        assert ign.status_code == 200
        assert ign.json()["psa_tickets"][0]["remote_closed"] is False

        # Resolved closes ticket via PATCH without calling /notes when post_internal_notes=False
        patch_9203 = mock.patch("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets/9203").mock(
            return_value=httpx.Response(200, json={"id": 9203, "status": {"name": "Closed"}, "closedFlag": True})
        )
        res = await client.patch("/api/vulnerabilities/CVE-2026-9203/status", json={"status": "resolved"})
        assert res.status_code == 200
        assert patch_9203.call_count == 1


@pytest.mark.asyncio
async def test_manual_ticket_overrides_link_unlink_and_psa_filters(api_client):
    client, app = api_client
    await _seed_vuln(app.state.db, "CVE-2026-9301", status="open")
    await _seed_vuln(app.state.db, "CVE-2026-9302", status="open")
    await _seed_vuln(app.state.db, "CVE-2026-9303", status="open")

    ch_resp = await client.post(
        "/api/channels",
        json={"name": "Override CW", "channel_type": "connectwise", "enabled": True, "config": _cw_config()},
    )
    assert ch_resp.status_code == 201
    channel_id = ch_resp.json()["id"]

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            side_effect=[
                httpx.Response(200, json=[]),
                httpx.Response(200, json=[{"id": 9922, "status": {"name": "In Progress"}, "closedFlag": False}]),
            ]
        )
        create_route = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            return_value=httpx.Response(201, json={"id": 9911, "status": {"name": "New"}})
        )

        ov_resp = await client.post(
            "/api/vulnerabilities/CVE-2026-9301/psa/ticket",
            json={
                "channel_id": channel_id,
                "type_name": "Incident",
                "subtype_name": "Patching",
                "item_name": "Urgent",
            },
        )
        assert ov_resp.status_code == 200
        created_body = json.loads(create_route.calls[0].request.content)
        assert created_body["type"] == {"name": "Incident"}
        assert created_body["subType"] == {"name": "Patching"}
        assert created_body["item"] == {"name": "Urgent"}

        link_resp = await client.post(
            "/api/vulnerabilities/CVE-2026-9302/psa/link",
            json={"ticket_id": 9922, "channel_id": channel_id},
        )
        assert link_resp.status_code == 200
        assert link_resp.json()["link"]["ticket_id"] == 9922

    linked = await client.get("/api/vulnerabilities?psa=linked")
    open_tickets = await client.get("/api/vulnerabilities?psa=open_ticket")
    unlinked = await client.get("/api/vulnerabilities?psa=unlinked")
    assert {v["cve_id"] for v in linked.json()["items"]} == {"CVE-2026-9301", "CVE-2026-9302"}
    assert {v["cve_id"] for v in open_tickets.json()["items"]} == {"CVE-2026-9301", "CVE-2026-9302"}
    assert {v["cve_id"] for v in unlinked.json()["items"]} == {"CVE-2026-9303"}

    unlink_resp = await client.delete(f"/api/vulnerabilities/CVE-2026-9302/psa/link/{channel_id}/9922")
    assert unlink_resp.status_code == 200
    assert unlink_resp.json()["vulnerability"]["psa_tickets"] == []

    unlinked_after = await client.get("/api/vulnerabilities?psa=unlinked")
    assert {v["cve_id"] for v in unlinked_after.json()["items"]} == {"CVE-2026-9302", "CVE-2026-9303"}


@pytest.mark.asyncio
async def test_connectwise_custom_templates_and_optional_initial_internal_note(api_client):
    from app.notifiers.connectwise import render_cw_template

    # Safe placeholder substitution must never evaluate Python attribute traversal
    safe = render_cw_template(
        "Alert {cve_id} {cve_id.__class__} {unknown_var}",
        {"cve_id": "CVE-2026-9401"},
    )
    assert safe == "Alert CVE-2026-9401 {cve_id.__class__} {unknown_var}"

    client, app = api_client
    await _seed_vuln(app.state.db, "CVE-2026-9401", status="open")

    custom_cfg = _cw_config(
        title_template="SEC-ALERT {cve_id} ({severity}) - {vendor}",
        description_template="Client Overview for {cve_id}: {title}",
        initial_internal_note_template="Tech Checklist: Verify {vendor} {product} before {kev_due_date}.",
        resolved_note_template="Custom Resolved Note for {cve_id}: {reason}",
    )
    ch_resp = await client.post(
        "/api/channels",
        json={"name": "Template CW", "channel_type": "connectwise", "enabled": True, "config": custom_cfg},
    )
    assert ch_resp.status_code == 201
    channel_id = ch_resp.json()["id"]

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            return_value=httpx.Response(200, json=[])
        )
        create_route = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            return_value=httpx.Response(201, json={"id": 9401, "status": {"name": "New"}})
        )
        init_note_route = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets/9401/notes").mock(
            return_value=httpx.Response(201, json={"id": 31})
        )

        # Create ticket via API with custom initial_internal_note override
        resp = await client.post(
            "/api/vulnerabilities/CVE-2026-9401/psa/ticket",
            json={"channel_id": channel_id, "initial_internal_note": "Tech Only: Check {vendor} firewall {cve_id}."},
        )
        assert resp.status_code == 200

    ticket_payload = json.loads(create_route.calls[0].request.content)
    assert ticket_payload["summary"] == "SEC-ALERT CVE-2026-9401 (CRITICAL) - Fortinet"
    assert ticket_payload["initialDescription"] == "Client Overview for CVE-2026-9401: Test Advisory for CVE-2026-9401"

    note_payload = json.loads(init_note_route.calls[0].request.content)
    assert note_payload["internalAnalysisFlag"] is True
    assert note_payload["text"] == "Tech Only: Check Fortinet firewall CVE-2026-9401."

    # Verify custom resolved note template uses {reason} without duplicating "Reason:"
    with respx.mock(assert_all_called=True) as mock:
        mock.patch("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets/9401").mock(
            return_value=httpx.Response(200, json={"id": 9401, "status": {"name": "Closed"}, "closedFlag": True})
        )
        res_note_route = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets/9401/notes").mock(
            return_value=httpx.Response(201, json={"id": 32})
        )
        r = await client.patch(
            "/api/vulnerabilities/CVE-2026-9401/status",
            json={"status": "resolved", "reason": "Upgraded firmware"},
        )
        assert r.status_code == 200

    res_note_body = json.loads(res_note_route.calls[0].request.content)
    assert res_note_body["internalAnalysisFlag"] is True
    assert res_note_body["text"] == "Custom Resolved Note for CVE-2026-9401: Upgraded firmware"


async def _seed_vuln_custom(db, cve_id: str, *, is_kev: bool = True) -> None:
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
            ) VALUES (?, ?, ?, 'Fortinet', 'FortiOS', '[]', 9.8, '', 'CRITICAL',
                      0.82, 0.97, ?, ?, '2026-12-01', '2026-12-20', 'Patch now', 'Known',
                      'cisa_kev', '[]', ?, ?, '[{"id": 1, "name": "Edge"}]',
                      'open', ?, ?)
            """,
            (
                cve_id,
                f"Advisory {cve_id}",
                "Critical vulnerability.",
                now,
                1 if is_kev else 0,
                now,
                now,
                now,
                now,
            ),
        )
        await conn.commit()


@pytest.mark.asyncio
async def test_connectwise_opt_in_routing_excludes_broadcast_rules(api_client):
    from app.services.dispatcher import dispatch_alerts_for_cves

    client, app = api_client
    await _seed_vuln_custom(app.state.db, "CVE-2026-9501", is_kev=True)

    wh_resp = await client.post(
        "/api/channels",
        json={"name": "SecOps Webhook", "channel_type": "webhook", "enabled": True, "config": {"webhook_url": "https://wh.example.invalid/hook"}},
    )
    assert wh_resp.status_code == 201

    cw_resp = await client.post(
        "/api/channels",
        json={"name": "Guard CW", "channel_type": "connectwise", "enabled": True, "config": _cw_config(auto_create_mode="routed_rules")},
    )
    assert cw_resp.status_code == 201

    with respx.mock(assert_all_called=True) as mock:
        wh_route = mock.post("https://wh.example.invalid/hook").mock(return_value=httpx.Response(200, json={"ok": True}))
        async with httpx.AsyncClient() as http_client:
            # Rule leaves channel_ids=[] (broadcast all alert channels, must NOT call ConnectWise)
            stats = await dispatch_alerts_for_cves(
                app.state.db,
                http_client,
                {"CVE-2026-9501": [{"id": 1, "name": "Broadcast Rule", "channel_ids": []}]},
            )

    assert wh_route.call_count == 1
    assert stats["sent"] == 1


@pytest.mark.asyncio
async def test_connectwise_manual_only_suppresses_auto_but_allows_manual_api(api_client):
    from app.services.dispatcher import dispatch_alerts_for_cves

    client, app = api_client
    await _seed_vuln_custom(app.state.db, "CVE-2026-9502", is_kev=True)

    cw_resp = await client.post(
        "/api/channels",
        json={"name": "Manual CW", "channel_type": "connectwise", "enabled": True, "config": _cw_config(auto_create_mode="manual")},
    )
    assert cw_resp.status_code == 201
    cw_id = cw_resp.json()["id"]

    # Auto-dispatch with explicit ConnectWise channel_id must skip without calling CW
    with respx.mock(assert_all_called=True):
        async with httpx.AsyncClient() as http_client:
            stats = await dispatch_alerts_for_cves(
                app.state.db,
                http_client,
                {"CVE-2026-9502": [{"id": 1, "name": "Routed CW Rule", "channel_ids": [cw_id]}]},
            )
    assert stats["sent"] == 0
    assert stats["skipped"] == 1

    # Manual creation endpoint must still work
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            return_value=httpx.Response(200, json=[])
        )
        create_route = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            return_value=httpx.Response(201, json={"id": 9502, "status": {"name": "New"}})
        )
        manual_resp = await client.post("/api/vulnerabilities/CVE-2026-9502/psa/ticket", json={"channel_id": cw_id})
        assert manual_resp.status_code == 200
        assert create_route.call_count == 1
        assert manual_resp.json()["outcomes"][0]["ticket_id"] == 9502


@pytest.mark.asyncio
async def test_connectwise_kev_only_mode_filters_non_kev(api_client):
    from app.services.dispatcher import dispatch_alerts_for_cves

    client, app = api_client
    await _seed_vuln_custom(app.state.db, "CVE-2026-9503", is_kev=False)
    await _seed_vuln_custom(app.state.db, "CVE-2026-9504", is_kev=True)

    cw_resp = await client.post(
        "/api/channels",
        json={"name": "KEV CW", "channel_type": "connectwise", "enabled": True, "config": _cw_config(auto_create_mode="kev_only")},
    )
    assert cw_resp.status_code == 201
    cw_id = cw_resp.json()["id"]

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            return_value=httpx.Response(200, json=[])
        )
        create_route = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            return_value=httpx.Response(201, json={"id": 9504, "status": {"name": "New"}})
        )
        async with httpx.AsyncClient() as http_client:
            stats = await dispatch_alerts_for_cves(
                app.state.db,
                http_client,
                {
                    "CVE-2026-9503": [{"id": 1, "name": "Routed CW", "channel_ids": [cw_id]}],
                    "CVE-2026-9504": [{"id": 1, "name": "Routed CW", "channel_ids": [cw_id]}],
                },
            )

    assert create_route.call_count == 1
    assert stats["sent"] == 1
    assert stats["skipped"] == 1


@pytest.mark.asyncio
async def test_connectwise_max_tickets_per_poll_cap(api_client):
    from app.services.dispatcher import dispatch_alerts_for_cves

    client, app = api_client
    await _seed_vuln_custom(app.state.db, "CVE-2026-9505", is_kev=True)
    await _seed_vuln_custom(app.state.db, "CVE-2026-9506", is_kev=True)

    cw_resp = await client.post(
        "/api/channels",
        json={
            "name": "Capped CW",
            "channel_type": "connectwise",
            "enabled": True,
            "config": _cw_config(auto_create_mode="routed_rules", max_tickets_per_poll=1),
        },
    )
    assert cw_resp.status_code == 201
    cw_id = cw_resp.json()["id"]

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            return_value=httpx.Response(200, json=[])
        )
        create_route = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            return_value=httpx.Response(201, json={"id": 9505, "status": {"name": "New"}})
        )
        async with httpx.AsyncClient() as http_client:
            stats = await dispatch_alerts_for_cves(
                app.state.db,
                http_client,
                {
                    "CVE-2026-9505": [{"id": 1, "name": "Routed CW", "channel_ids": [cw_id]}],
                    "CVE-2026-9506": [{"id": 1, "name": "Routed CW", "channel_ids": [cw_id]}],
                },
            )

    assert create_route.call_count == 1
    assert stats["sent"] == 1
    assert stats["skipped"] == 1

    async with app.state.db.connect() as conn:
        hist_cur = await conn.execute(
            "SELECT cve_id, status, detail FROM alert_history WHERE cve_id = 'CVE-2026-9506'"
        )
        row = await hist_cur.fetchone()
    assert row is not None
    assert row["status"] == "skipped"
    assert "safety cap (1)" in row["detail"]


@pytest.mark.asyncio
async def test_connectwise_kev_or_trending_mode_allows_trending_rule(api_client):
    from app.services.dispatcher import dispatch_alerts_for_cves

    client, app = api_client
    await _seed_vuln_custom(app.state.db, "CVE-2026-9507", is_kev=False)
    await _seed_vuln_custom(app.state.db, "CVE-2026-9508", is_kev=False)

    cw_resp = await client.post(
        "/api/channels",
        json={
            "name": "KEV+Trending CW",
            "channel_type": "connectwise",
            "enabled": True,
            "config": _cw_config(auto_create_mode="kev_or_trending"),
        },
    )
    assert cw_resp.status_code == 201
    cw_id = cw_resp.json()["id"]

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            return_value=httpx.Response(200, json=[])
        )
        create_route = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            return_value=httpx.Response(201, json={"id": 9508, "status": {"name": "New"}})
        )
        async with httpx.AsyncClient() as http_client:
            stats = await dispatch_alerts_for_cves(
                app.state.db,
                http_client,
                {
                    # Normal non-KEV rule should be skipped in kev_or_trending mode
                    "CVE-2026-9507": [{"id": 1, "name": "Normal Rule", "channel_ids": [cw_id], "min_blog_sources": 0}],
                    # Trending 3+ rule should create ticket even when non-KEV
                    "CVE-2026-9508": [{"id": 2, "name": "Trending 3+", "channel_ids": [cw_id], "min_blog_sources": 3}],
                },
            )

    assert create_route.call_count == 1
    assert stats["sent"] == 1
    assert stats["skipped"] == 1


@pytest.mark.asyncio
async def test_blog_mentions_disabled_by_default_does_not_post_notes(api_client):
    from app.services.psa_sync import append_blog_mentions_to_open_psa_tickets

    client, app = api_client
    await _seed_vuln_custom(app.state.db, "CVE-2026-9601", is_kev=True)

    ch_resp = await client.post(
        "/api/channels",
        json={"name": "Default CW", "channel_type": "connectwise", "enabled": True, "config": _cw_config()},
    )
    assert ch_resp.status_code == 201
    ch_id = ch_resp.json()["id"]
    await upsert_ticket_link(app.state.db, "CVE-2026-9601", ch_id, 9601, remote_closed=False)

    items = [
        {
            "id": 101,
            "feed_name": "Huntress Threat Blog",
            "feed_category": "Vendor Blog",
            "title": "New IOCs for CVE-2026-9601",
            "link": "https://www.huntress.com/blog/test",
            "summary": "IOC details",
            "cve_ids": ["CVE-2026-9601"],
        }
    ]
    with respx.mock(assert_all_called=True):
        async with httpx.AsyncClient() as http_client:
            res = await append_blog_mentions_to_open_psa_tickets(app.state.db, http_client, items)

    assert res["posted"] == 0
    assert res["skipped"] == 1


@pytest.mark.asyncio
async def test_blog_mentions_batch_scope_dedup_and_stop_on_close(api_client):
    from app.services.psa_sync import append_blog_mentions_to_open_psa_tickets

    client, app = api_client
    await _seed_vuln_custom(app.state.db, "CVE-2026-9602", is_kev=True)

    ch_resp = await client.post(
        "/api/channels",
        json={
            "name": "Blog Notes CW",
            "channel_type": "connectwise",
            "enabled": True,
            "config": _cw_config(append_blog_mentions=True, blog_mention_scope="vendor_blogs"),
        },
    )
    assert ch_resp.status_code == 201
    ch_id = ch_resp.json()["id"]
    await upsert_ticket_link(app.state.db, "CVE-2026-9602", ch_id, 9602, remote_closed=False)

    # Seed matching rss_items rows because psa_ticket_blog_notes has FK to rss_items(id)
    now = utc_now_iso()
    async with app.state.db.connect() as conn:
        await conn.execute(
            "INSERT INTO rss_feeds (id, name, url, category, enabled, created_at) VALUES (901, 'Huntress', 'https://h.invalid/rss', 'Vendor Blog', 1, ?)",
            (now,),
        )
        await conn.execute(
            "INSERT INTO rss_feeds (id, name, url, category, enabled, created_at) VALUES (902, 'Sophos', 'https://s.invalid/rss', 'Vendor Blog', 1, ?)",
            (now,),
        )
        await conn.execute(
            "INSERT INTO rss_feeds (id, name, url, category, enabled, created_at) VALUES (903, 'NewsSite', 'https://n.invalid/rss', 'News', 1, ?)",
            (now,),
        )
        await conn.execute(
            "INSERT INTO rss_items (id, feed_id, guid, title, link, summary, cve_ids_json, created_at) VALUES (9101, 901, 'g1', 'Huntress Writeup', 'https://h.invalid/1', 'IOC summary 1', '[\"CVE-2026-9602\"]', ?)",
            (now,),
        )
        await conn.execute(
            "INSERT INTO rss_items (id, feed_id, guid, title, link, summary, cve_ids_json, created_at) VALUES (9102, 902, 'g2', 'Sophos Writeup', 'https://s.invalid/2', 'IOC summary 2', '[\"CVE-2026-9602\"]', ?)",
            (now,),
        )
        await conn.execute(
            "INSERT INTO rss_items (id, feed_id, guid, title, link, summary, cve_ids_json, created_at) VALUES (9103, 903, 'g3', 'News Recap', 'https://n.invalid/3', 'News summary', '[\"CVE-2026-9602\"]', ?)",
            (now,),
        )
        await conn.execute(
            "INSERT INTO rss_items (id, feed_id, guid, title, link, summary, cve_ids_json, created_at) VALUES (9104, 901, 'g4', 'Post-Close Writeup', 'https://h.invalid/4', 'Late IOC', '[\"CVE-2026-9602\"]', ?)",
            (now,),
        )
        await conn.commit()

    batch_items = [
        {"id": 9101, "feed_name": "Huntress", "feed_category": "Vendor Blog", "title": "Huntress Writeup", "link": "https://h.invalid/1", "summary": "IOC summary 1", "cve_ids": ["CVE-2026-9602"]},
        {"id": 9102, "feed_name": "Sophos", "feed_category": "Vendor Blog", "title": "Sophos Writeup", "link": "https://s.invalid/2", "summary": "IOC summary 2", "cve_ids": ["CVE-2026-9602"]},
        {"id": 9103, "feed_name": "NewsSite", "feed_category": "News", "title": "News Recap", "link": "https://n.invalid/3", "summary": "News summary", "cve_ids": ["CVE-2026-9602"]},
    ]

    with respx.mock(assert_all_called=True) as mock:
        note_route = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets/9602/notes").mock(
            return_value=httpx.Response(201, json={"id": 88})
        )
        async with httpx.AsyncClient() as http_client:
            first = await append_blog_mentions_to_open_psa_tickets(app.state.db, http_client, batch_items)
            # Re-running with the same items must deduplicate and make zero extra API calls
            second = await append_blog_mentions_to_open_psa_tickets(app.state.db, http_client, batch_items)

    assert first["posted"] == 1
    assert second["posted"] == 0
    assert note_route.call_count == 1
    body = json.loads(note_route.calls[0].request.content)
    assert body["internalAnalysisFlag"] is True
    assert "Huntress Writeup" in body["text"]
    assert "Sophos Writeup" in body["text"]
    assert "News Recap" not in body["text"]

    # Once ticket link is closed, subsequent blog posts must NOT post notes
    await upsert_ticket_link(app.state.db, "CVE-2026-9602", ch_id, 9602, remote_closed=True)
    later_items = [
        {"id": 9104, "feed_name": "Huntress", "feed_category": "Vendor Blog", "title": "Post-Close Writeup", "link": "https://h.invalid/4", "summary": "Late IOC", "cve_ids": ["CVE-2026-9602"]},
    ]
    with respx.mock(assert_all_called=True):
        async with httpx.AsyncClient() as http_client:
            after_close = await append_blog_mentions_to_open_psa_tickets(app.state.db, http_client, later_items)
    assert after_close["posted"] == 0



