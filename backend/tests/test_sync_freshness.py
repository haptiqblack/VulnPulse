"""Tests for Dashboard data freshness summary in /api/stats and persisted sync state."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest


@pytest.mark.asyncio
async def test_stats_sync_sources_persisted_freshness_states(api_client):
    client, app = api_client
    db = app.state.db

    now = datetime.now(timezone.utc).replace(microsecond=0)
    fresh_iso = (now - timedelta(minutes=3)).isoformat()
    stale_iso = (now - timedelta(hours=3)).isoformat()

    # Simulate persisted sync metadata across restarts (scheduler disabled in test fixture)
    await db.set_setting("kev_poll_interval_minutes", "15")
    await db.set_setting("nvd_poll_interval_minutes", "30")
    await db.set_setting("last_sync_at_cisa_kev", fresh_iso)
    await db.set_setting("last_sync_at_nvd_cve", stale_iso)
    await db.set_setting("last_sync_error_rss_feeds", "HTTP 503 upstream")
    await db.set_setting("last_sync_at_rss_feeds", stale_iso)

    resp = await client.get("/api/stats")
    assert resp.status_code == 200
    data = resp.json()

    assert "sync_sources" in data
    by_id = {s["id"]: s for s in data["sync_sources"]}
    assert set(by_id.keys()) == {
        "cisa_kev",
        "nvd_cve",
        "epss_sync",
        "rss_feeds",
        "psa_sync",
        "cw_company_sync",
        "ninjaone_sync",
    }

    assert by_id["cisa_kev"]["freshness"] == "fresh"
    assert by_id["cisa_kev"]["last_sync_at"] == fresh_iso
    assert by_id["nvd_cve"]["freshness"] == "stale"
    assert by_id["rss_feeds"]["freshness"] == "error"
    assert "503" in by_id["rss_feeds"]["last_error"]
    assert by_id["psa_sync"]["freshness"] == "disabled"
    assert by_id["ninjaone_sync"]["freshness"] == "disabled"


@pytest.mark.asyncio
async def test_scheduler_trigger_accepts_cw_company_sync_route(api_client):
    client, _ = api_client
    resp = await client.post("/api/scheduler/trigger/cw_company_sync")
    assert resp.status_code == 200
    body = resp.json()
    assert body["job"] == "cw_company_sync"
    assert body["result"]["status"] == "skipped"


@pytest.mark.asyncio
async def test_scheduler_trigger_epss_sync_route(api_client, monkeypatch):
    from app.services import scheduler as sched_mod

    called = {"count": 0, "force": False}

    async def fake_backfill(db, client, *, force=False):
        called["count"] += 1
        called["force"] = force
        return {"status": "ok", "candidates": 3, "enriched": 2}

    monkeypatch.setattr(sched_mod, "enrich_epss_backfill", fake_backfill)

    client, _ = api_client
    resp = await client.post("/api/scheduler/trigger/epss_sync")
    assert resp.status_code == 200
    body = resp.json()
    assert body["job"] == "epss_sync"
    assert body["result"] == {"status": "ok", "candidates": 3, "enriched": 2}
    assert called == {"count": 1, "force": True}
