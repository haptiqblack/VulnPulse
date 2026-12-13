"""Security regression tests covering auth, CSRF, encryption, SSRF, headers, redaction, and icons."""

from __future__ import annotations

import logging
import ssl

import httpx
import pytest
import respx

from app.notifiers.base import MASK_SENTINEL
from app.notifiers.email_smtp import SmtpEmailNotifier
from app.pollers.http_client import create_http_client
from app.pollers.rss_poller import poll_rss_feeds
from app.utils.crypto import ENC_PREFIX
from app.utils.redact import redact_secrets
from app.utils.rss_parser import parse_feed


@pytest.mark.asyncio
async def test_local_auth_setup_and_session_lifecycle(local_api_client):
    client, app = local_api_client

    # Unauthenticated: protected route -> 401, /api/health -> minimal
    assert (await client.get("/api/watchlist")).status_code == 401
    health_unauth = await client.get("/api/health")
    assert health_unauth.status_code == 200
    assert health_unauth.json() == {"status": "ok"}

    status = (await client.get("/api/auth/status")).json()
    assert status["auth_mode"] == "local"
    assert status["setup_required"] is True
    assert status["authenticated"] is False

    # Wrong setup token -> 403
    bad_setup = await client.post(
        "/api/auth/setup",
        json={"setup_token": "wrong-token", "username": "admin", "password": "SuperStrongPassword123!"},
    )
    assert bad_setup.status_code == 403

    # Valid setup token -> 200, sets vp_session cookie
    good_setup = await client.post(
        "/api/auth/setup",
        json={"setup_token": app.state.setup_token, "username": "admin", "password": "SuperStrongPassword123!"},
    )
    assert good_setup.status_code == 200
    assert "vp_session" in client.cookies

    # Now authenticated
    assert (await client.get("/api/watchlist")).status_code == 200
    health_authed = await client.get("/api/health")
    assert "db_wal_mode" in health_authed.json()

    # Second setup attempt -> 409
    second_setup = await client.post(
        "/api/auth/setup",
        json={"setup_token": "anything", "username": "admin", "password": "SuperStrongPassword123!"},
    )
    assert second_setup.status_code == 409


@pytest.mark.asyncio
async def test_login_rate_limiting(local_api_client):
    client, app = local_api_client
    await client.post(
        "/api/auth/setup",
        json={"setup_token": app.state.setup_token, "username": "admin", "password": "SuperStrongPassword123!"},
    )
    await client.post("/api/auth/logout")

    for _ in range(5):
        resp = await client.post("/api/auth/login", json={"username": "admin", "password": "wrong-password"})
        assert resp.status_code == 401

    locked = await client.post("/api/auth/login", json={"username": "admin", "password": "wrong-password"})
    assert locked.status_code == 429
    assert "Retry-After" in locked.headers


@pytest.mark.asyncio
async def test_csrf_header_and_origin_enforcement(api_client):
    client, _ = api_client
    # Missing X-Requested-With -> 403
    no_hdr = await client.post(
        "/api/watchlist",
        headers={"X-Requested-With": ""},
        json={"name": "Rule1"},
    )
    assert no_hdr.status_code == 403

    # Foreign Origin -> 403
    bad_origin = await client.post(
        "/api/watchlist",
        headers={"X-Requested-With": "VulnPulse", "Origin": "https://evil.example"},
        json={"name": "Rule1"},
    )
    assert bad_origin.status_code == 403


@pytest.mark.asyncio
async def test_secret_reentry_and_encryption_at_rest(api_client):
    client, app = api_client

    create_resp = await client.post(
        "/api/channels",
        json={
            "name": "Webhook Primary",
            "channel_type": "webhook",
            "config": {"webhook_url": "https://hooks.example.com/v1", "secret": "my-hmac-secret"},
            "enabled": True,
        },
    )
    assert create_resp.status_code == 201
    cid = create_resp.json()["id"]
    assert create_resp.json()["config"]["secret"] == MASK_SENTINEL

    # Verify DB stores enc:v1: rather than plaintext
    async with app.state.db.connect() as conn:
        cur = await conn.execute("SELECT config_json FROM notification_channels WHERE id = ?", (cid,))
        raw_json = (await cur.fetchone())["config_json"]
    assert ENC_PREFIX in raw_json
    assert "my-hmac-secret" not in raw_json

    # Changing webhook_url while keeping masked sentinel -> 400
    exfil_attempt = await client.put(
        f"/api/channels/{cid}",
        json={
            "name": "Webhook Hijacked",
            "config": {"webhook_url": "https://attacker.example.com/steal", "secret": MASK_SENTINEL},
        },
    )
    assert exfil_attempt.status_code == 400

    # Updating name with same destination -> 200 and preserves secret
    ok_update = await client.put(
        f"/api/channels/{cid}",
        json={
            "name": "Webhook Renamed",
            "config": {"webhook_url": "https://hooks.example.com/v1", "secret": MASK_SENTINEL},
        },
    )
    assert ok_update.status_code == 200

    # NVD API key encrypted in app_settings
    await client.put("/api/settings", json={"nvd_api_key": "nvd-secret-abc"})
    async with app.state.db.connect() as conn:
        cur = await conn.execute("SELECT value FROM app_settings WHERE key = 'nvd_api_key'")
        stored_nvd = (await cur.fetchone())["value"]
    assert stored_nvd.startswith(ENC_PREFIX)
    assert "nvd-secret-abc" not in stored_nvd


@pytest.mark.asyncio
async def test_ssrf_blocks_direct_and_redirect_targets(api_client, db):
    client, _ = api_client
    for bad_url in (
        "http://127.0.0.1/feed.xml",
        "http://metadata.test/latest/meta-data/",
        "http://internal.test/rss.xml",
    ):
        resp = await client.post("/api/feeds", json={"name": "Bad Feed", "url": bad_url})
        assert resp.status_code == 400

    # Create valid public feed then redirect it to loopback.test during poll
    ok_resp = await client.post(
        "/api/feeds",
        json={"name": "Redirecting Feed", "url": "https://public.example.com/feed.xml"},
    )
    assert ok_resp.status_code == 201
    feed_id = ok_resp.json()["id"]

    with respx.mock() as mock:
        mock.get("https://public.example.com/feed.xml").mock(
            return_value=httpx.Response(302, headers={"Location": "http://loopback.test/secret"})
        )
        async with create_http_client() as guarded_client:
            res = await poll_rss_feeds(db, guarded_client, feed_id=feed_id, force=True)

    assert res["results"][0]["status"] == "error"
    assert "Blocked destination" in res["results"][0]["error"]


def test_rss_drops_javascript_links_and_redact_masks_secrets():
    xml = """<rss version="2.0"><channel><item>
      <title>XSS Test</title>
      <link>javascript:alert(1)</link>
      <guid>xss-1</guid>
    </item></channel></rss>"""
    items = parse_feed(xml)
    assert len(items) == 1
    assert items[0].link == ""

    assert "bot***" in redact_secrets("POST https://api.telegram.org/bot123456:ABC_SECRET/sendMessage")
    assert "services/***" in redact_secrets("https://hooks.slack.com/services/T00/B00/SECRET")
    assert "webhooks/***" in redact_secrets("https://discord.com/api/webhooks/123/SECRET")
    assert "sig=***" in redact_secrets("https://prod.westus.logic.azure.com:443/workflows/1?sig=TOPSECRET")
    assert logging.getLogger("httpx").level >= logging.WARNING


@pytest.mark.asyncio
async def test_security_headers_and_docs_disabled(api_client):
    client, _ = api_client
    for path in ("/", "/api/health"):
        resp = await client.get(path)
        assert resp.status_code == 200
        assert "script-src 'self'" in resp.headers.get("content-security-policy", "")
        assert resp.headers.get("x-frame-options") == "DENY"
        assert resp.headers.get("x-content-type-options") == "nosniff"

    assert (await client.get("/docs")).status_code == 404
    assert (await client.get("/openapi.json")).status_code == 404


@pytest.mark.asyncio
async def test_smtp_refuses_plaintext_creds_and_verifies_tls(monkeypatch):
    notifier = SmtpEmailNotifier()
    payload_args = (
        {
            "host": "smtp.example.com",
            "port": 25,
            "security": "none",
            "username": "user",
            "password": "pw",
            "from_address": "a@example.com",
            "to_addresses": "b@example.com",
        },
    )
    async with httpx.AsyncClient() as client:
        res = await notifier.send_test(client, payload_args[0], "http://localhost:8080")
    assert not res.ok
    assert "unencrypted" in res.detail.lower()

    captured_contexts = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=15):
            pass

        def ehlo(self):
            pass

        def starttls(self, context=None):
            captured_contexts.append(context)

        def login(self, u, p):
            pass

        def send_message(self, msg):
            pass

        def quit(self):
            pass

    monkeypatch.setattr("app.notifiers.email_smtp.smtplib.SMTP", FakeSMTP)
    async with httpx.AsyncClient() as client:
        ok_res = await notifier.send_test(
            client,
            {
                "host": "smtp.example.com",
                "port": 587,
                "security": "starttls",
                "username": "user",
                "password": "pw",
                "from_address": "a@example.com",
                "to_addresses": "b@example.com",
            },
            "http://localhost:8080",
        )
    assert ok_res.ok
    assert len(captured_contexts) == 1
    assert isinstance(captured_contexts[0], ssl.SSLContext)


@pytest.mark.asyncio
async def test_vendor_icon_endpoint_validation_and_fallbacks(api_client):
    client, _ = api_client
    png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
    ico_bytes = b"\x00\x00\x01\x00" + b"\x00" * 16

    f1 = (await client.post("/api/feeds", json={"name": "PNG Vendor", "url": "https://pngvendor.example.com/feed"})).json()["id"]
    f2 = (await client.post("/api/feeds", json={"name": "SVG Vendor", "url": "https://svgvendor.example.com/feed"})).json()["id"]
    f3 = (await client.post("/api/feeds", json={"name": "Fake Vendor", "url": "https://fakevendor.example.com/feed"})).json()["id"]

    with respx.mock() as mock:
        mock.get("https://pngvendor.example.com/").mock(
            return_value=httpx.Response(
                200,
                text='<html><head><link rel="apple-touch-icon" href="/logo.png"></head></html>',
            )
        )
        mock.get("https://pngvendor.example.com/logo.png").mock(return_value=httpx.Response(200, content=png_bytes))

        mock.get("https://svgvendor.example.com/").mock(
            return_value=httpx.Response(
                200,
                text='<html><head><link rel="icon" type="image/svg+xml" href="/logo.svg"></head></html>',
            )
        )
        mock.get("https://svgvendor.example.com/apple-touch-icon.png").mock(return_value=httpx.Response(404))
        mock.get("https://svgvendor.example.com/favicon.ico").mock(return_value=httpx.Response(200, content=ico_bytes))

        mock.get("https://fakevendor.example.com/").mock(
            return_value=httpx.Response(
                200,
                text='<html><head><link rel="icon" href="/evil.png"></head></html>',
            )
        )
        mock.get("https://fakevendor.example.com/evil.png").mock(
            return_value=httpx.Response(200, content=b"<html>not an image</html>")
        )
        mock.get("https://fakevendor.example.com/apple-touch-icon.png").mock(return_value=httpx.Response(404))
        mock.get("https://fakevendor.example.com/favicon.ico").mock(return_value=httpx.Response(404))

        r1 = await client.get(f"/api/feeds/{f1}/icon")
        assert r1.status_code == 200
        assert r1.headers["content-type"] == "image/png"

        r2 = await client.get(f"/api/feeds/{f2}/icon")
        assert r2.status_code == 200
        assert r2.headers["content-type"] == "image/x-icon"

        r3 = await client.get(f"/api/feeds/{f3}/icon")
        assert r3.status_code == 404
