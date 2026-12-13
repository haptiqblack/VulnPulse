"""Tests for audit logging, WAL-safe local backups, and backup policy settings."""

from __future__ import annotations

import io
import sqlite3
import tempfile
import zipfile
from pathlib import Path

import pytest


@pytest.mark.asyncio
async def test_audit_logs_recording_filtering_and_export(api_client):
    client, _ = api_client

    rule_resp = await client.post(
        "/api/watchlist",
        json={"name": "Fortinet Audit", "vendor_keyword": "fortinet", "min_cvss": 7.0},
    )
    assert rule_resp.status_code == 201

    upd_settings = await client.put("/api/settings", json={"backup_retention_count": 10})
    assert upd_settings.status_code == 200
    assert upd_settings.json()["backup_retention_count"] == 10

    logs_resp = await client.get("/api/audit-logs?category=config")
    assert logs_resp.status_code == 200
    items = logs_resp.json()["items"]
    actions = [r["action"] for r in items]
    assert "rule.created" in actions
    assert "settings.updated" in actions

    q_resp = await client.get("/api/audit-logs?q=Fortinet%20Audit")
    assert q_resp.status_code == 200
    assert len(q_resp.json()["items"]) == 1

    csv_resp = await client.get("/api/audit-logs/export?format=csv&category=config")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    assert "rule.created" in csv_resp.text

    json_resp = await client.get("/api/audit-logs/export?format=json&category=config")
    assert json_resp.status_code == 200
    assert len(json_resp.json()["audit_logs"]) >= 2


@pytest.mark.asyncio
async def test_backup_creation_integrity_retention_and_security(api_client):
    client, app = api_client
    cfg = app.state.config

    # Plant custom icon and a secret.key to ensure custom icons ARE backed up and secret.key is NOT
    custom_dir = cfg.data_dir / "icons" / "custom"
    custom_dir.mkdir(parents=True, exist_ok=True)
    (custom_dir / "feed_4.png").write_bytes(b"\x89PNG\r\n\x1a\nfake")
    (cfg.data_dir / "secret.key").write_text("DO-NOT-BUNDLE", encoding="utf-8")

    # Configure retention=2 and trigger 3 backups back-to-back
    await client.put("/api/settings", json={"backup_retention_count": 2, "backup_interval_hours": 12})
    created_names = []
    for _ in range(3):
        b_resp = await client.post("/api/backups")
        assert b_resp.status_code == 201
        created_names.append(b_resp.json()["filename"])

    list_resp = await client.get("/api/backups")
    assert list_resp.status_code == 200
    listed = list_resp.json()["items"]
    assert len(listed) == 2
    assert listed[0]["filename"] == created_names[-1]

    # Download newest backup and verify WAL-safe SQLite integrity & secret.key exclusion
    latest_name = created_names[-1]
    dl_resp = await client.get(f"/api/backups/{latest_name}")
    assert dl_resp.status_code == 200
    assert dl_resp.headers["content-type"] == "application/zip"

    with zipfile.ZipFile(io.BytesIO(dl_resp.content), "r") as zf:
        names = set(zf.namelist())
        assert "app.db" in names
        assert "icons/custom/feed_4.png" in names
        assert "secret.key" not in names

        with tempfile.TemporaryDirectory() as tmp:
            extracted_db = Path(tmp) / "app.db"
            extracted_db.write_bytes(zf.read("app.db"))
            conn = sqlite3.connect(str(extracted_db))
            try:
                res = conn.execute("PRAGMA integrity_check;").fetchone()
                assert res[0] == "ok"
            finally:
                conn.close()

    # Path traversal / invalid filename must be rejected cleanly with 400
    bad_dl = await client.get("/api/backups/not-a-valid-backup.zip")
    assert bad_dl.status_code == 400

    # Delete backup
    del_resp = await client.delete(f"/api/backups/{latest_name}")
    assert del_resp.status_code == 200
    assert len((await client.get("/api/backups")).json()["items"]) == 1
