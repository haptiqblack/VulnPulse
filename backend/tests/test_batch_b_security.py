"""Security regression tests for Batch B hardening."""

from __future__ import annotations

import ipaddress
import zipfile

import httpx
import pytest
import respx

from app.database import utc_now_iso
from app.pollers.http_client import create_http_client
from app.pollers.rss_poller import poll_rss_feeds
from app.services.backup import _create_backup_sync
from app.utils import net_guard
from app.utils.redact import redact_secrets


@pytest.mark.asyncio
async def test_ninjaone_secret_reentry_required_on_base_url_change(api_client):
    client, _ = api_client

    save_ok = await client.put(
        "/api/integrations/ninjaone",
        json={
            "enabled": True,
            "base_url": "https://app.ninjarmm.example",
            "client_id": "nj-cid",
            "client_secret": "super-secret-value",
        },
    )
    assert save_ok.status_code == 200

    # Changing base_url via /test without re-entering secret -> 400
    test_hijack = await client.post(
        "/api/integrations/ninjaone/test",
        json={
            "enabled": True,
            "base_url": "https://attacker.example",
            "client_id": "nj-cid",
            "client_secret": "********",
        },
    )
    assert test_hijack.status_code == 400
    assert "re-entering" in test_hijack.json()["detail"].lower()

    # Changing base_url via PUT without re-entering secret -> 400
    put_hijack = await client.put(
        "/api/integrations/ninjaone",
        json={
            "enabled": True,
            "base_url": "https://attacker.example",
            "client_id": "nj-cid",
            "client_secret": "********",
        },
    )
    assert put_hijack.status_code == 400


@pytest.mark.asyncio
async def test_rss_enforces_strict_ssrf_even_when_allow_private_enabled(api_client):
    client, app = api_client
    db = app.state.db
    net_guard.configure(True)
    try:
        # Even when ALLOW_PRIVATE_TARGETS=true, creating a feed pointing at LAN fails
        resp = await client.post(
            "/api/feeds",
            json={
                "name": "Evil LAN Feed",
                "url": "http://internal.test/feed.xml",
                "category": "News",
                "enabled": True,
            },
        )
        assert resp.status_code == 400

        # Redirect from public feed to LAN URL must also be blocked on poll
        feed_ok = await client.post(
            "/api/feeds",
            json={
                "name": "Public Feed",
                "url": "https://public.example/feed.xml",
                "category": "News",
                "enabled": True,
            },
        )
        assert feed_ok.status_code == 201
        fid = feed_ok.json()["id"]

        async with create_http_client() as http_client:
            with respx.mock() as mock:
                mock.get("https://public.example/feed.xml").mock(
                    return_value=httpx.Response(302, headers={"Location": "http://internal.test/secret"})
                )
                poll_res = await poll_rss_feeds(db, http_client, feed_id=fid, force=True)

        assert poll_res["results"][0]["status"] == "error"
        assert "Blocked destination" in poll_res["results"][0]["error"]
    finally:
        net_guard.configure(False)


@pytest.mark.asyncio
async def test_net_guard_blocks_transition_and_zero_nets_and_invalid_ports():
    assert net_guard.is_ip_allowed(ipaddress.ip_address("0.1.2.3"), allow_private=True) is False
    # 2002:0a00:0001::1 embeds 10.0.0.1 in 6to4
    assert net_guard.is_ip_allowed(ipaddress.ip_address("2002:0a00:0001::1"), allow_private=False) is False
    # Invalid port -> BlockedDestinationError (never ValueError 500)
    with pytest.raises(net_guard.BlockedDestinationError):
        await net_guard.assert_safe_url("https://example.com:99999/hook")


@pytest.mark.asyncio
async def test_csv_export_neutralizes_formula_injection(api_client):
    client, app = api_client
    db = app.state.db
    now = utc_now_iso()
    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO audit_logs (created_at, actor, category, action, target, detail, ip_address)
            VALUES (?, '=HYPERLINK("http://evil")', 'auth', 'auth.login_failed', '+cmd|calc', '@SUM(1,2)', '1.2.3.4')
            """,
            (now,),
        )
        await conn.commit()

    csv_resp = await client.get("/api/audit-logs/export?format=csv")
    assert csv_resp.status_code == 200
    text = csv_resp.text
    assert "'=HYPERLINK" in text
    assert "'+cmd|calc" in text
    assert "'@SUM(1,2)" in text


@pytest.mark.asyncio
async def test_chunked_request_without_content_length_enforces_max_bytes(local_api_client):
    from dataclasses import replace

    client, app = local_api_client
    app.state.config = replace(app.state.config, max_request_bytes=200)

    async def chunk_gen():
        yield b'{"username": "admin", "password": "'
        yield b"A" * 250
        yield b'"}'

    resp = await client.post("/api/auth/login", content=chunk_gen())
    assert resp.status_code == 413


@pytest.mark.asyncio
async def test_auth_status_hides_posture_unauth_and_setup_rate_limited(local_api_client):
    client, app = local_api_client
    unauth = (await client.get("/api/auth/status")).json()
    assert "secret_key_source" not in unauth
    assert "allow_private_targets" not in unauth

    for _ in range(5):
        bad = await client.post(
            "/api/auth/setup",
            json={"setup_token": "wrong", "username": "admin", "password": "SuperStrongPassword123!"},
        )
        assert bad.status_code == 403

    locked = await client.post(
        "/api/auth/setup",
        json={"setup_token": "wrong", "username": "admin", "password": "SuperStrongPassword123!"},
    )
    assert locked.status_code == 429


@pytest.mark.asyncio
async def test_yaml_import_rejects_alias_bomb_and_excess_rules(api_client):
    client, _ = api_client
    bomb = (
        "rules:\n"
        "  - &r\n"
        "    name: 'A'\n"
        "    vendor_keyword: 'foo'\n"
        + ("  - *r\n" * 60)
    )
    resp_bomb = await client.post("/api/watchlist/import", json={"content": bomb})
    assert resp_bomb.status_code == 400

    # 501 distinct rules without aliases -> rejected by 500 rule limit
    many = "rules:\n" + "".join(f"  - name: Rule {i}\n" for i in range(501))
    resp_many = await client.post("/api/watchlist/import", json={"content": many})
    assert resp_many.status_code == 400


def test_redact_secrets_and_backup_skips_symlinks(tmp_path):
    masked = redact_secrets('{"client_secret": "s3cr3t", "access_token": "tok123", "apiKey": "k99"}')
    assert "s3cr3t" not in masked
    assert "tok123" not in masked
    assert "k99" not in masked

    db_file = tmp_path / "app.db"
    import sqlite3

    con = sqlite3.connect(str(db_file))
    con.execute("CREATE TABLE t (x INT)")
    con.commit()
    con.close()

    icons_dir = tmp_path / "icons" / "custom"
    icons_dir.mkdir(parents=True)
    secret_file = tmp_path / "secret.key"
    secret_file.write_text("TOP-SECRET", encoding="utf-8")
    (icons_dir / "real.png").write_bytes(b"png")
    try:
        (icons_dir / "evil.png").symlink_to(secret_file)
        symlink_created = True
    except OSError:
        symlink_created = False

    res = _create_backup_sync(db_file, tmp_path, keep_count=2)
    zpath = tmp_path / "backups" / res["filename"]
    with zipfile.ZipFile(zpath, "r") as zf:
        names = set(zf.namelist())
        assert "app.db" in names
        assert "icons/custom/real.png" in names
        if symlink_created:
            assert "icons/custom/evil.png" not in names


@pytest.mark.asyncio
async def test_settings_rejects_unsafe_public_url_scheme(api_client):
    client, _ = api_client
    bad = await client.put("/api/settings", json={"public_url": "javascript:alert(1)"})
    assert bad.status_code == 400
