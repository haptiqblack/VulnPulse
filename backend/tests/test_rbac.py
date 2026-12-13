"""Tests for Multi-User Attribution, RBAC, User Management, Profiles, and Avatars."""

from __future__ import annotations

import base64
from dataclasses import replace
import json

import aiosqlite
import httpx
import pytest
import respx

from app.database import utc_now_iso
from app.main import create_app
from app.security.passwords import hash_password

_PNG_1X1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)


async def _login_as(app, username: str, password: str) -> httpx.AsyncClient:
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
        headers={"X-Requested-With": "VulnPulse", "User-Agent": f"TestClient/{username}"},
    )
    resp = await client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return client


@pytest.mark.asyncio
async def test_legacy_admin_migration_preserves_login_and_session(local_test_config):
    # Pre-create legacy SQLite DB with app_settings admin credentials and no users rows
    db_path = local_test_config.db_path
    legacy_hash = hash_password("LegacyAdminPass123!")
    now = utc_now_iso()
    async with aiosqlite.connect(str(db_path)) as conn:
        await conn.execute(
            "CREATE TABLE app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        await conn.execute(
            "INSERT INTO app_settings (key, value) VALUES ('admin_username', 'legacyadmin'), ('admin_password_hash', ?)",
            (legacy_hash,),
        )
        await conn.commit()

    app = create_app(local_test_config)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            headers={"X-Requested-With": "VulnPulse"},
        ) as client:
            st = (await client.get("/api/auth/status")).json()
            assert st["setup_required"] is False

            login_resp = await client.post(
                "/api/auth/login",
                json={"username": "legacyadmin", "password": "LegacyAdminPass123!"},
            )
            assert login_resp.status_code == 200
            assert login_resp.json()["role"] == "admin"

            users_resp = await client.get("/api/users")
            assert users_resp.status_code == 200
            assert len(users_resp.json()["items"]) == 1
            assert users_resp.json()["items"][0]["username"] == "legacyadmin"
            assert users_resp.json()["items"][0]["role"] == "admin"


@pytest.mark.asyncio
async def test_rbac_permission_matrix_and_channel_config_redaction(local_api_client):
    client, app = local_api_client
    db = app.state.db
    now = utc_now_iso()

    setup = await client.post(
        "/api/auth/setup",
        json={"setup_token": app.state.setup_token, "username": "rootadmin", "password": "AdminPassword123!"},
    )
    assert setup.status_code == 200

    # Admin creates a channel with sensitive config + a CVE + an analyst & viewer
    ch = await client.post(
        "/api/channels",
        json={
            "name": "Ops Webhook",
            "channel_type": "webhook",
            "enabled": True,
            "config": {"webhook_url": "https://hooks.example/secret-path", "bearer_token": "super-secret"},
        },
    )
    assert ch.status_code == 201
    ch_id = ch.json()["id"]

    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO vulnerabilities (cve_id, source, title, description, vendor, product, severity, status, created_at, updated_at)
            VALUES ('CVE-2026-7100', 'nvd', 'Matrix CVE', 'Desc', 'Acme', 'Edge', 'HIGH', 'open', ?, ?)
            """,
            (now, now),
        )
        await conn.commit()

    u_analyst = await client.post(
        "/api/users",
        json={
            "username": "janalyst",
            "display_name": "Jane Analyst",
            "role": "analyst",
            "password": "AnalystPassword123!",
            "must_change_password": False,
        },
    )
    assert u_analyst.status_code == 201

    u_viewer = await client.post(
        "/api/users",
        json={
            "username": "bviewer",
            "display_name": "Bob Viewer",
            "role": "viewer",
            "password": "ViewerPassword123!",
            "must_change_password": False,
        },
    )
    assert u_viewer.status_code == 201

    analyst_client = await _login_as(app, "janalyst", "AnalystPassword123!")
    viewer_client = await _login_as(app, "bviewer", "ViewerPassword123!")
    try:
        # Viewer: read allowed, mutations + admin routes rejected (403)
        assert (await viewer_client.get("/api/vulnerabilities")).status_code == 200
        assert (await viewer_client.get("/api/watchlist")).status_code == 200
        assert (await viewer_client.get("/api/feeds")).status_code == 200
        assert (await viewer_client.get("/api/alerts")).status_code == 200
        assert (await viewer_client.patch("/api/vulnerabilities/CVE-2026-7100/status", json={"status": "acknowledged"})).status_code == 403
        assert (await viewer_client.post("/api/watchlist", json={"name": "ViewerRule"})).status_code == 403
        assert (await viewer_client.post("/api/feeds", json={"name": "F", "url": "https://example.com/rss.xml"})).status_code == 403
        assert (await viewer_client.post("/api/scheduler/trigger/cisa_kev")).status_code == 403
        assert (await viewer_client.get("/api/users")).status_code == 403
        assert (await viewer_client.get("/api/settings")).status_code == 403
        assert (await viewer_client.get("/api/audit-logs")).status_code == 403
        assert (await viewer_client.get("/api/integrations/ninjaone")).status_code == 403

        # Non-admins receive channel summaries without config secrets/destinations
        v_chs = (await viewer_client.get("/api/channels")).json()
        assert len(v_chs) == 1
        assert v_chs[0]["config"] == {}

        # Analyst: triage, rules, feeds, allowed sync triggers succeed; admin-only endpoints blocked (403)
        triage = await analyst_client.patch(
            "/api/vulnerabilities/CVE-2026-7100/status",
            json={"status": "acknowledged", "reason": "Investigating"},
        )
        assert triage.status_code == 200
        assert triage.json()["triaged_by"] == "janalyst"

        rule_resp = await analyst_client.post("/api/watchlist", json={"name": "AnalystRule", "vendor_keyword": "acme"})
        assert rule_resp.status_code == 201

        assert (await analyst_client.get("/api/channels/types")).status_code == 403
        assert (await analyst_client.delete(f"/api/channels/{ch_id}")).status_code == 403
        assert (await analyst_client.get("/api/settings")).status_code == 403
        assert (await analyst_client.get("/api/audit-logs")).status_code == 403
        assert (await analyst_client.get("/api/backups")).status_code == 403
        assert (await analyst_client.get("/api/users")).status_code == 403
        assert (await analyst_client.post("/api/vulnerabilities/seed-kev")).status_code == 403
        assert (await analyst_client.post("/api/scheduler/trigger/backup")).status_code == 403
        assert (await analyst_client.post("/api/scheduler/trigger/ninjaone_sync")).status_code == 403
    finally:
        await analyst_client.aclose()
        await viewer_client.aclose()


@pytest.mark.asyncio
async def test_user_lifecycle_last_admin_guard_and_forced_password_change(local_api_client):
    client, app = local_api_client
    await client.post(
        "/api/auth/setup",
        json={"setup_token": app.state.setup_token, "username": "primaryadmin", "password": "AdminPassword123!"},
    )
    me = (await client.get("/api/auth/status")).json()
    admin_id = me["user_id"]

    # Duplicate username rejected (case-insensitive) -> 409
    dup = await client.post(
        "/api/users",
        json={"username": "PRIMARYADMIN", "role": "viewer", "password": "OtherPassword123!"},
    )
    assert dup.status_code == 409

    # Self-demotion, self-disable, self-delete blocked -> 400
    assert (await client.patch(f"/api/users/{admin_id}", json={"role": "analyst"})).status_code == 400
    assert (await client.patch(f"/api/users/{admin_id}", json={"enabled": False})).status_code == 400
    assert (await client.delete(f"/api/users/{admin_id}")).status_code == 400

    # Create second user with must_change_password=True
    created = await client.post(
        "/api/users",
        json={
            "username": "tech1",
            "display_name": "Tech One",
            "role": "analyst",
            "password": "TempPassword123!",
            "must_change_password": True,
        },
    )
    assert created.status_code == 201
    tech_id = created.json()["id"]

    tech_client = await _login_as(app, "tech1", "TempPassword123!")
    try:
        # Blocked from API calls until password changed
        blocked = await tech_client.get("/api/vulnerabilities")
        assert blocked.status_code == 403
        assert blocked.json()["code"] == "password_change_required"

        ch_pw = await tech_client.post(
            "/api/auth/change-password",
            json={"current_password": "TempPassword123!", "new_password": "NewTechPassword123!"},
        )
        assert ch_pw.status_code == 200
        assert (await tech_client.get("/api/vulnerabilities")).status_code == 200

        # Admin disables tech1 -> existing tech_client session is immediately rejected (401)
        dis = await client.patch(f"/api/users/{tech_id}", json={"enabled": False})
        assert dis.status_code == 200
        assert (await tech_client.get("/api/vulnerabilities")).status_code == 401
    finally:
        await tech_client.aclose()

    # Delete tech1 succeeds
    del_resp = await client.delete(f"/api/users/{tech_id}")
    assert del_resp.status_code == 200


@pytest.mark.asyncio
async def test_profile_avatar_upload_and_per_user_attribution(local_api_client):
    client, app = local_api_client
    db = app.state.db
    now = utc_now_iso()

    await client.post(
        "/api/auth/setup",
        json={"setup_token": app.state.setup_token, "username": "secadmin", "password": "AdminPassword123!"},
    )

    # Upload valid PNG avatar + update display name
    b64_png = "data:image/png;base64," + base64.b64encode(_PNG_1X1).decode("ascii")
    av_resp = await client.post("/api/auth/profile/avatar", json={"image_base64": b64_png})
    assert av_resp.status_code == 200
    assert av_resp.json()["has_avatar"] is True
    avatar_url = av_resp.json()["avatar_url"]

    # Fetch uploaded avatar bytes cleanly
    get_av = await client.get(avatar_url)
    assert get_av.status_code == 200
    assert get_av.headers["content-type"] == "image/png"
    assert get_av.content == _PNG_1X1

    # SVG avatars must be rejected
    svg_b64 = base64.b64encode(b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>").decode()
    assert (await client.post("/api/auth/profile/avatar", json={"image_base64": svg_b64})).status_code == 400

    # Update display name
    prof = await client.patch("/api/auth/profile", json={"display_name": "Alex SecOps"})
    assert prof.status_code == 200
    assert prof.json()["display_name"] == "Alex SecOps"

    # Remove avatar
    assert (await client.delete("/api/auth/profile/avatar")).status_code == 200
    assert (await client.get(avatar_url)).status_code == 404

    # Attribution in ConnectWise PSA internal notes + audit_logs
    cw_ch = await client.post(
        "/api/channels",
        json={
            "name": "SecOps CW",
            "channel_type": "connectwise",
            "enabled": True,
            "config": {
                "site_url": "https://cw.example.invalid",
                "company_id": "msp",
                "public_key": "pub",
                "private_key": "priv",
                "client_id": "cid",
                "board_name": "SecOps",
                "two_way_sync": True,
                "closed_status_name": "Closed",
                "post_internal_notes": True,
            },
        },
    )
    assert cw_ch.status_code == 201
    cw_id = cw_ch.json()["id"]

    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO vulnerabilities (cve_id, source, title, description, vendor, product, severity, status, created_at, updated_at)
            VALUES ('CVE-2026-7200', 'nvd', 'Attr CVE', 'Desc', 'Acme', 'Edge', 'CRITICAL', 'open', ?, ?)
            """,
            (now, now),
        )
        await conn.execute(
            """
            INSERT INTO psa_ticket_links (cve_id, channel_id, company_identifier, ticket_id, remote_status, remote_closed, last_synced_at, created_at)
            VALUES ('CVE-2026-7200', ?, '', 4242, 'Open', 0, ?, ?)
            """,
            (cw_id, now, now),
        )
        await conn.commit()

    with respx.mock(assert_all_called=True) as mock:
        mock.patch("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets/4242").mock(
            return_value=httpx.Response(200, json={"id": 4242, "status": {"name": "Closed"}})
        )
        note_route = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets/4242/notes").mock(
            return_value=httpx.Response(201, json={"id": 1})
        )
        res = await client.patch(
            "/api/vulnerabilities/CVE-2026-7200/status",
            json={"status": "resolved", "reason": "Patched"},
        )

    assert res.status_code == 200
    assert res.json()["triaged_by"] == "secadmin"
    note_payload = json.loads(note_route.calls[0].request.content)
    assert "Actioned by: Alex SecOps" in note_payload["text"]

    logs = (await client.get("/api/audit-logs?limit=10")).json()["items"]
    assert any(row["action"] == "vuln.status_changed" and row["actor"] == "secadmin" for row in logs)


@pytest.mark.asyncio
async def test_trusted_user_header_attribution_in_none_mode(test_config):
    cfg = replace(test_config, trusted_user_header="Remote-User")
    app = create_app(cfg)
    now = utc_now_iso()
    async with app.router.lifespan_context(app):
        async with app.state.db.connect() as conn:
            await conn.execute(
                """
                INSERT INTO vulnerabilities (cve_id, source, title, description, vendor, product, severity, status, created_at, updated_at)
                VALUES ('CVE-2026-7300', 'nvd', 'SSO CVE', 'Desc', 'Acme', 'Edge', 'HIGH', 'open', ?, ?)
                """,
                (now, now),
            )
            await conn.commit()

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            headers={"X-Requested-With": "VulnPulse", "Remote-User": "sso.tech@msp.example"},
        ) as client:
            st = (await client.get("/api/auth/status")).json()
            assert st["username"] == "sso.tech@msp.example"
            assert st["role"] == "admin"

            triage = await client.patch(
                "/api/vulnerabilities/CVE-2026-7300/status",
                json={"status": "ignored", "reason": "False positive"},
            )
            assert triage.status_code == 200
            assert triage.json()["triaged_by"] == "sso.tech@msp.example"
