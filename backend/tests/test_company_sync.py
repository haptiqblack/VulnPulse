"""Tests for ConnectWise company type-filtered sync, shared directory, and recommendation-only matching."""

from __future__ import annotations

import httpx
import pytest
import respx

from app.database import utc_now_iso
from app.notifiers.connectwise import ConnectWiseNotifier
from app.services.company_sync import sync_connectwise_companies


def _cw_cfg(**overrides) -> dict:
    cfg = {
        "site_url": "https://cw.example.invalid",
        "company_id": "mspco",
        "public_key": "pub",
        "private_key": "priv",
        "client_id": "cid",
        "board_name": "SecOps",
        "company_identifier": "MSPInternal",
        "company_sync_types": [],
        "company_sync_active_only": True,
        "company_sync_all_types": False,
    }
    cfg.update(overrides)
    return cfg


@pytest.mark.asyncio
async def test_connectwise_metadata_loads_company_types(api_client):
    client, _ = api_client

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/boards").mock(
            return_value=httpx.Response(200, json=[{"id": 1, "name": "SecOps"}])
        )
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/priorities").mock(
            return_value=httpx.Response(200, json=[{"id": 1, "name": "High"}])
        )
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/company/companies/types").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {"id": 1, "name": "Client"},
                    {"id": 5, "name": "Internal"},
                    {"id": 7, "name": "Prospect"},
                ],
            )
        )
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/boards/1/statuses").mock(
            return_value=httpx.Response(200, json=[{"id": 1, "name": "New", "closedStatus": False}])
        )
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/boards/1/types").mock(
            return_value=httpx.Response(200, json=[])
        )
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/boards/1/subtypes").mock(
            return_value=httpx.Response(200, json=[])
        )
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/boards/1/items").mock(
            return_value=httpx.Response(200, json=[])
        )

        async with httpx.AsyncClient() as http_client:
            opts = await ConnectWiseNotifier().fetch_metadata_options(
                http_client, _cw_cfg(), board_name="SecOps"
            )

    assert opts["company_types"] == [
        {"id": 1, "name": "Client"},
        {"id": 5, "name": "Internal"},
        {"id": 7, "name": "Prospect"},
    ]


@pytest.mark.asyncio
async def test_company_sync_requires_types_unless_all_enabled(api_client):
    client, _ = api_client
    ch_resp = await client.post(
        "/api/channels",
        json={"name": "CW", "channel_type": "connectwise", "enabled": True, "config": _cw_cfg()},
    )
    assert ch_resp.status_code == 201

    resp = await client.post("/api/integrations/companies/connectwise/sync", json={})
    assert resp.status_code == 400
    assert "Company Type" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_company_sync_type_filter_recommendations_and_manual_accept(api_client):
    client, app = api_client
    db = app.state.db
    now = utc_now_iso()

    ch_resp = await client.post(
        "/api/channels",
        json={
            "name": "CW",
            "channel_type": "connectwise",
            "enabled": True,
            "config": _cw_cfg(company_sync_types=["Client", "Internal"], company_sync_active_only=True),
        },
    )
    assert ch_resp.status_code == 201
    cw_ch_id = ch_resp.json()["id"]

    # Seed NinjaOne organizations directly
    async with db.connect() as conn:
        await conn.execute(
            "INSERT INTO ninjaone_orgs (org_id, org_name, device_count, cw_company_identifier, is_internal, updated_at) VALUES (1, 'Acme Systems, LLC', 14, '', 0, ?)",
            (now,),
        )
        await conn.execute(
            "INSERT INTO ninjaone_orgs (org_id, org_name, device_count, cw_company_identifier, is_internal, updated_at) VALUES (2, 'Northwind Healthcare Group', 9, '', 0, ?)",
            (now,),
        )
        await conn.execute(
            "INSERT INTO ninjaone_orgs (org_id, org_name, device_count, cw_company_identifier, is_internal, updated_at) VALUES (3, 'Our MSP HQ', 6, '', 1, ?)",
            (now,),
        )
        await conn.commit()

    cw_types_payload = [
        {"id": 1, "name": "Client"},
        {"id": 5, "name": "Internal"},
        {"id": 7, "name": "Prospect"},
    ]
    cw_companies_payload = [
        {
            "id": 101,
            "identifier": "ACME",
            "name": "Acme Systems Inc.",
            "status": {"name": "Active"},
            "types": [{"name": "Client"}],
            "deletedFlag": False,
        },
        {
            "id": 102,
            "identifier": "NORTHWIND",
            "name": "Northwind Healthcare",
            "status": {"name": "Active"},
            "types": [{"name": "Client"}],
            "deletedFlag": False,
        },
        {
            "id": 103,
            "identifier": "BETA",
            "name": "Beta Logistics",
            "status": {"name": "Active"},
            "types": [{"name": "Client"}],
            "deletedFlag": False,
        },
        {
            "id": 104,
            "identifier": "OLDCO",
            "name": "Old Inactive Co",
            "status": {"name": "Inactive"},
            "types": [{"name": "Client"}],
            "deletedFlag": False,
        },
    ]

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/company/companies/types").mock(
            return_value=httpx.Response(200, json=cw_types_payload)
        )
        comp_route = mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/company/companies").mock(
            return_value=httpx.Response(200, json=cw_companies_payload)
        )

        sync_res = await client.post("/api/integrations/companies/connectwise/sync", json={"channel_id": cw_ch_id})

    assert sync_res.status_code == 200
    assert sync_res.json()["synced"] == 3  # Old Inactive Co filtered out
    req_params = comp_route.calls[0].request.url.params
    assert req_params["childconditions"] == "types/id in (1,5)"
    assert req_params["conditions"] == "deletedFlag=false"

    # Shared mapping endpoint returns suggestions WITHOUT auto-linking
    mapping = (await client.get("/api/integrations/companies")).json()
    assert mapping["summary"]["cw_company_count"] == 3
    assert mapping["summary"]["matched_count"] == 0
    assert mapping["summary"]["suggested_count"] == 2
    assert mapping["summary"]["unmatched_cw_count"] == 3

    rows_by_id = {r["org_id"]: r for r in mapping["ninjaone_rows"]}
    assert rows_by_id[1]["mapping_status"] == "suggested"
    assert rows_by_id[1]["cw_company_identifier"] == ""  # Never auto-linked
    assert rows_by_id[1]["suggestion"]["identifier"] == "ACME"
    assert rows_by_id[1]["suggestion"]["confidence"] == "high"

    assert rows_by_id[2]["mapping_status"] == "suggested"
    assert rows_by_id[2]["suggestion"]["identifier"] == "NORTHWIND"

    assert rows_by_id[3]["mapping_status"] == "internal_default"

    # Explicit user acceptance maps the org cleanly
    accept_resp = await client.put(
        "/api/integrations/companies/ninjaone/1",
        json={"cw_company_id": 101, "cw_company_identifier": "ACME", "is_internal": False},
    )
    assert accept_resp.status_code == 200
    assert accept_resp.json()["cw_company_id"] == 101

    mapping_after = (await client.get("/api/integrations/companies")).json()
    assert mapping_after["summary"]["matched_count"] == 1
    assert mapping_after["summary"]["suggested_count"] == 1
    assert mapping_after["summary"]["unmatched_cw_count"] == 2

    # Re-sync: ACME identifier renamed -> updates linked org; NORTHWIND still suggested; BETA still CW-only;
    # if ACME is removed later -> flagged as stale
    renamed_payload = [
        {
            "id": 101,
            "identifier": "ACMESYS",
            "name": "Acme Systems Inc.",
            "status": {"name": "Active"},
            "types": [{"name": "Client"}],
            "deletedFlag": False,
        }
    ]
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/company/companies/types").mock(
            return_value=httpx.Response(200, json=cw_types_payload)
        )
        mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/company/companies").mock(
            return_value=httpx.Response(200, json=renamed_payload)
        )
        async with httpx.AsyncClient() as http_client:
            res2 = await sync_connectwise_companies(db, http_client, channel_id=cw_ch_id)

    assert res2["synced"] == 1
    mapping_renamed = (await client.get("/api/integrations/companies")).json()
    rows2 = {r["org_id"]: r for r in mapping_renamed["ninjaone_rows"]}
    assert rows2[1]["cw_company_identifier"] == "ACMESYS"
    assert rows2[1]["mapping_status"] == "matched"
    # Org 2 has no matching company now -> unmapped; let's map org 2 to a missing ID to verify stale flag
    await client.put(
        "/api/integrations/companies/ninjaone/2",
        json={"cw_company_id": 999, "cw_company_identifier": "MISSING", "is_internal": False},
    )
    mapping_stale = (await client.get("/api/integrations/companies")).json()
    assert mapping_stale["summary"]["stale_count"] == 1
