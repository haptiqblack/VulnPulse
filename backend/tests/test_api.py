"""FastAPI integration tests for health, watchlist, channels, feeds, vulnerabilities, and settings."""

from __future__ import annotations

import httpx
import pytest
import respx

from app.notifiers.base import MASK_SENTINEL
from app.pollers.cisa_kev import CISA_KEV_URL


@pytest.mark.asyncio
async def test_health_confirms_wal_mode(api_client):
    client, _ = api_client
    resp = await client.get("/api/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["db_wal_mode"] is True


@pytest.mark.asyncio
async def test_watchlist_crud_and_json_yaml_import_export(api_client):
    client, _ = api_client

    create_resp = await client.post(
        "/api/watchlist",
        json={
            "name": "Microsoft High",
            "vendor_keyword": "microsoft",
            "product_keyword": "",
            "min_cvss": 7.5,
            "kev_only": False,
            "enabled": True,
            "channel_ids": [],
        },
    )
    assert create_resp.status_code == 201
    rule_id = create_resp.json()["id"]

    toggle_resp = await client.patch(f"/api/watchlist/{rule_id}/toggle")
    assert toggle_resp.status_code == 200
    assert toggle_resp.json()["enabled"] is False

    export_yaml = await client.get("/api/watchlist/export?format=yaml")
    assert export_yaml.status_code == 200
    assert "Microsoft High" in export_yaml.text

    export_json = await client.get("/api/watchlist/export?format=json")
    assert export_json.status_code == 200

    import_resp = await client.post(
        "/api/watchlist/import",
        json={"content": export_yaml.text, "replace": True},
    )
    assert import_resp.status_code == 200
    assert import_resp.json()["imported"] == 1

    rules = (await client.get("/api/watchlist")).json()
    assert len(rules) == 1


@pytest.mark.asyncio
async def test_channels_secret_masking_and_test_alert(api_client):
    client, _ = api_client
    types_resp = await client.get("/api/channels/types")
    assert types_resp.status_code == 200
    type_names = {t["channel_type"] for t in types_resp.json()}
    assert {"teams", "slack", "discord", "telegram", "webhook", "connectwise", "smtp"} <= type_names

    ch_resp = await client.post(
        "/api/channels",
        json={
            "name": "Teams SecOps",
            "channel_type": "teams",
            "config": {"webhook_url": "https://teams.test.invalid/webhook/secret-token"},
            "enabled": True,
        },
    )
    assert ch_resp.status_code == 201
    ch_data = ch_resp.json()
    assert ch_data["config"]["webhook_url"] == MASK_SENTINEL

    # Updating name while leaving masked sentinel preserves secret
    upd_resp = await client.put(
        f"/api/channels/{ch_data['id']}",
        json={"name": "Teams Renamed", "config": {"webhook_url": MASK_SENTINEL}},
    )
    assert upd_resp.status_code == 200
    assert upd_resp.json()["name"] == "Teams Renamed"

    with respx.mock() as mock:
        mock.post("https://teams.test.invalid/webhook/secret-token").mock(return_value=httpx.Response(202))
        test_resp = await client.post(f"/api/channels/{ch_data['id']}/test")
        assert test_resp.status_code == 200
        assert test_resp.json()["ok"] is True

    alerts_resp = await client.get("/api/alerts")
    assert alerts_resp.status_code == 200
    assert alerts_resp.json()["total"] == 1

    tg_resp = await client.post(
        "/api/channels",
        json={
            "name": "Telegram SOC",
            "channel_type": "telegram",
            "config": {"bot_token": "999:secret", "chat_id": "-100123456"},
            "enabled": True,
        },
    )
    assert tg_resp.status_code == 201
    assert tg_resp.json()["config"]["bot_token"] == MASK_SENTINEL


@pytest.mark.asyncio
async def test_feeds_seeded_and_settings_masking(api_client):
    client, _ = api_client
    feeds = (await client.get("/api/feeds")).json()
    assert len(feeds) == 16
    names = {f["name"] for f in feeds}
    for expected in (
        "MSRC Security Update Guide",
        "CISA Cybersecurity Advisories",
        "BleepingComputer",
        "Sophos Threat Research",
        "Huntress Threat Blog",
        "CrowdStrike Blog",
        "FortiGuard Labs",
        "Arctic Wolf Labs",
        "Rapid7 Blog",
        "Cisco Talos",
        "SentinelOne Labs",
        "Microsoft Security Blog",
        "Palo Alto Unit 42",
        "SANS ISC",
        "WatchTowr Labs",
        "The Hacker News",
    ):
        assert expected in names

    blogs = (await client.get("/api/feeds?category=Vendor%20Blog")).json()
    assert len(blogs) == 12
    assert all(b["notify_enabled"] is True for b in blogs)

    toggled = await client.patch(f"/api/feeds/{blogs[0]['id']}/toggle-notify")
    assert toggled.status_code == 200
    assert toggled.json()["notify_enabled"] is False

    items_resp = await client.get("/api/feeds/items?category=Vendor%20Blog")
    assert items_resp.status_code == 200

    upd = await client.put(
        "/api/settings",
        json={"nvd_api_key": "my-secret-nvd-key", "kev_poll_interval_minutes": 10},
    )
    assert upd.status_code == 200
    assert upd.json()["nvd_api_key"] == MASK_SENTINEL
    assert upd.json()["nvd_api_key_set"] is True
    assert upd.json()["kev_poll_interval_minutes"] == 10


@pytest.mark.asyncio
async def test_seed_kev_and_vulnerability_status_update(api_client):
    client, _ = api_client
    kev_payload = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-9001",
                "vendorProject": "Ivanti",
                "product": "Connect Secure",
                "vulnerabilityName": "Ivanti Auth Bypass",
                "shortDescription": "Exploited in the wild.",
                "dateAdded": "2026-12-01",
                "dueDate": "2026-12-21",
                "requiredAction": "Apply mitigation.",
                "knownRansomwareCampaignUse": "Unknown",
            }
        ]
    }
    with respx.mock() as mock:
        mock.get(CISA_KEV_URL).mock(return_value=httpx.Response(200, json=kev_payload))
        seed_resp = await client.post("/api/vulnerabilities/seed-kev")
        assert seed_resp.status_code == 200
        assert seed_resp.json()["total"] == 1

    list_resp = await client.get("/api/vulnerabilities?kev_only=true")
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == 1

    patch_resp = await client.patch("/api/vulnerabilities/CVE-2026-9001/status", json={"status": "acknowledged"})
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "acknowledged"
