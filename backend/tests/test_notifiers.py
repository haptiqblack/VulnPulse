"""Unit tests for all modular notification plugins."""

from __future__ import annotations

import hashlib
import hmac
import json

import httpx
import pytest
import respx

from app.models import AlertPayload, ArticlePayload
from app.notifiers.connectwise import ConnectWiseNotifier
from app.notifiers.email_smtp import SmtpEmailNotifier, build_email_message
from app.notifiers.teams import TeamsNotifier
from app.notifiers.telegram import TelegramNotifier
from app.notifiers.webhook import DiscordNotifier, GenericWebhookNotifier, SlackNotifier


def _sample_payload(stage: str = "discovered") -> AlertPayload:
    return AlertPayload(
        cve_id="CVE-2026-8888",
        title="Critical Edge Gateway RCE",
        description="Unauthenticated remote code execution.",
        vendor="Fortinet",
        product="FortiOS",
        cvss_score=9.8,
        severity="CRITICAL",
        epss_score=0.91,
        epss_percentile=0.99,
        is_kev=stage == "kev_upgraded",
        kev_due_date="2026-12-30" if stage == "kev_upgraded" else None,
        kev_required_action="Upgrade immediately." if stage == "kev_upgraded" else "",
        kev_known_ransomware="Known" if stage == "kev_upgraded" else "",
        stage=stage,
        matched_rules=["Edge Firewalls"],
        references=["https://example.com/advisory"],
        public_url="https://vulnpulse.local",
        published_at="2026-12-12T00:00:00+00:00",
    )


@pytest.mark.asyncio
async def test_teams_slack_discord_and_generic_webhook():
    payload = _sample_payload("kev_upgraded")
    with respx.mock(assert_all_called=True) as mock:
        teams_route = mock.post("https://teams.example.invalid/hook").mock(return_value=httpx.Response(202))
        slack_route = mock.post("https://slack.example.invalid/hook").mock(return_value=httpx.Response(200))
        discord_route = mock.post("https://discord.example.invalid/hook").mock(return_value=httpx.Response(204))
        generic_route = mock.post("https://webhook.example.invalid/hook").mock(return_value=httpx.Response(200))

        async with httpx.AsyncClient() as client:
            t_res = await TeamsNotifier().send_alert(client, {"webhook_url": "https://teams.example.invalid/hook"}, payload)
            s_res = await SlackNotifier().send_alert(client, {"webhook_url": "https://slack.example.invalid/hook"}, payload)
            d_res = await DiscordNotifier().send_alert(client, {"webhook_url": "https://discord.example.invalid/hook"}, payload)
            g_res = await GenericWebhookNotifier().send_alert(
                client,
                {"webhook_url": "https://webhook.example.invalid/hook", "secret": "topsecret"},
                payload,
            )

    assert t_res.ok and s_res.ok and d_res.ok and g_res.ok
    teams_body = json.loads(teams_route.calls[0].request.content)
    assert teams_body["attachments"][0]["contentType"] == "application/vnd.microsoft.card.adaptive"

    slack_body = json.loads(slack_route.calls[0].request.content)
    assert "CVE-2026-8888" in slack_body["text"]

    discord_body = json.loads(discord_route.calls[0].request.content)
    assert discord_body["embeds"][0]["color"] == 0xDC2626

    raw_generic = generic_route.calls[0].request.content
    ts = generic_route.calls[0].request.headers["X-VulnPulse-Timestamp"]
    expected_sig = (
        "sha256="
        + hmac.new(b"topsecret", f"{ts}.".encode("ascii") + raw_generic, hashlib.sha256).hexdigest()
    )
    assert generic_route.calls[0].request.headers["X-VulnPulse-Signature"] == expected_sig


@pytest.mark.asyncio
async def test_connectwise_deduplication_and_ticket_creation():
    cfg = {
        "site_url": "https://cw.example.invalid",
        "company_id": "acme",
        "public_key": "pub",
        "private_key": "priv",
        "client_id": "cid-123",
        "board_name": "SecOps",
        "company_identifier": "InternalIT",
        "priority_name": "Priority 1 - Critical",
    }
    notifier = ConnectWiseNotifier()

    with respx.mock(assert_all_called=True) as mock:
        # 1) No existing ticket -> creates one
        search_empty = mock.get("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            side_effect=[
                httpx.Response(200, json=[]),
                httpx.Response(200, json=[{"id": 4242, "summary": "CVE-2026-8888"}]),
                httpx.Response(200, json=[{"id": 4242, "summary": "CVE-2026-8888"}]),
            ]
        )
        create_route = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets").mock(
            return_value=httpx.Response(201, json={"id": 4242})
        )
        note_route = mock.post("https://cw.example.invalid/v4_6_release/apis/3.0/service/tickets/4242/notes").mock(
            return_value=httpx.Response(201, json={"id": 99})
        )

        async with httpx.AsyncClient() as client:
            res_create = await notifier.send_alert(client, cfg, _sample_payload("discovered"))
            res_skip = await notifier.send_alert(client, cfg, _sample_payload("discovered"))
            res_upgrade = await notifier.send_alert(client, cfg, _sample_payload("kev_upgraded"))

    assert res_create.status == "sent" and "#4242" in res_create.detail
    assert create_route.call_count == 1
    assert res_skip.status == "skipped"
    assert res_upgrade.status == "sent" and note_route.call_count == 1
    assert search_empty.call_count == 3


@pytest.mark.asyncio
async def test_smtp_email_builds_multipart_and_sends(monkeypatch):
    sent_messages = []

    def fake_send(config, msg):
        sent_messages.append((config, msg))

    monkeypatch.setattr("app.notifiers.email_smtp._send_smtp_sync", fake_send)

    cfg = {
        "host": "smtp.example.invalid",
        "port": 587,
        "security": "starttls",
        "from_address": "vulnpulse@example.com",
        "to_addresses": "soc@example.com",
        "mode": "immediate",
    }
    payload = _sample_payload("kev_upgraded")
    msg = build_email_message(cfg, [payload])
    assert "CVE-2026-8888" in msg["Subject"]
    assert msg.is_multipart()

    async with httpx.AsyncClient() as client:
        res = await SmtpEmailNotifier().send_alert(client, cfg, payload)
    assert res.ok and res.status == "sent"
    assert len(sent_messages) == 1


@pytest.mark.asyncio
async def test_article_notifications_across_channels(monkeypatch):
    sent_emails = []
    monkeypatch.setattr("app.notifiers.email_smtp._send_smtp_sync", lambda c, m: sent_emails.append(m))

    article = ArticlePayload(
        feed_name="Huntress Threat Blog",
        feed_category="Vendor Blog",
        title="Active Exploitation Targeting Edge Appliances",
        link="https://www.huntress.com/blog/example",
        summary="Huntress observed rapid post-exploitation activity.",
        published_at="2026-12-12T12:00:00+00:00",
        cve_ids=["CVE-2026-4444"],
        public_url="http://localhost:8080",
    )

    with respx.mock(assert_all_called=True) as mock:
        mock.post("https://teams.example.invalid/art").mock(return_value=httpx.Response(202))
        mock.post("https://slack.example.invalid/art").mock(return_value=httpx.Response(200))
        mock.post("https://discord.example.invalid/art").mock(return_value=httpx.Response(204))
        hook_route = mock.post("https://hook.example.invalid/art").mock(return_value=httpx.Response(200))

        async with httpx.AsyncClient() as client:
            assert (await TeamsNotifier().send_article(client, {"webhook_url": "https://teams.example.invalid/art"}, article)).ok
            assert (await SlackNotifier().send_article(client, {"webhook_url": "https://slack.example.invalid/art"}, article)).ok
            assert (await DiscordNotifier().send_article(client, {"webhook_url": "https://discord.example.invalid/art"}, article)).ok
            assert (await GenericWebhookNotifier().send_article(client, {"webhook_url": "https://hook.example.invalid/art"}, article)).ok
            smtp_res = await SmtpEmailNotifier().send_article(
                client,
                {
                    "host": "smtp.example.invalid",
                    "port": 587,
                    "security": "none",
                    "from_address": "vp@example.com",
                    "to_addresses": "soc@example.com",
                },
                article,
            )

    assert smtp_res.ok and len(sent_emails) == 1
    hook_body = json.loads(hook_route.calls[0].request.content)
    assert hook_body["event_type"] == "article"
    assert hook_body["feed_name"] == "Huntress Threat Blog"


@pytest.mark.asyncio
async def test_telegram_alert_and_article_notifications():
    notifier = TelegramNotifier()
    cfg = {
        "bot_token": "12345:test-bot-token",
        "chat_id": "-100999888",
        "message_thread_id": "42",
        "disable_notification": "true",
    }
    payload = _sample_payload("kev_upgraded")
    article = ArticlePayload(
        feed_name="Sophos Threat Research",
        feed_category="Vendor Blog",
        title="Ransomware <Analysis> & Mitigation",
        link="https://www.sophos.com/en-us/blog/post",
        summary="Detailed breakdown of recent campaign.",
        cve_ids=["CVE-2026-8888"],
        public_url="https://vulnpulse.local",
    )

    with respx.mock(assert_all_called=True) as mock:
        tg_route = mock.post("https://api.telegram.org/bot12345:test-bot-token/sendMessage").mock(
            side_effect=[
                httpx.Response(200, json={"ok": True, "result": {"message_id": 101}}),
                httpx.Response(200, json={"ok": True, "result": {"message_id": 102}}),
            ]
        )
        async with httpx.AsyncClient() as client:
            alert_res = await notifier.send_alert(client, cfg, payload)
            art_res = await notifier.send_article(client, cfg, article)

    assert alert_res.ok and "#101" in alert_res.detail
    assert art_res.ok and "#102" in art_res.detail

    alert_body = json.loads(tg_route.calls[0].request.content)
    assert alert_body["chat_id"] == "-100999888"
    assert alert_body["message_thread_id"] == 42
    assert alert_body["disable_notification"] is True
    assert alert_body["parse_mode"] == "HTML"
    assert "CVE-2026-8888" in alert_body["text"]

    art_body = json.loads(tg_route.calls[1].request.content)
    assert "Ransomware &lt;Analysis&gt; &amp; Mitigation" in art_body["text"]
    assert art_body["disable_web_page_preview"] is False


@pytest.mark.asyncio
async def test_telegram_retries_on_429_retry_after(monkeypatch):
    from app.notifiers import telegram as tg_mod

    sleeps: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    monkeypatch.setattr(tg_mod, "_MIN_SEND_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(tg_mod.asyncio, "sleep", fake_sleep)
    tg_mod._CHAT_LOCKS.pop("-100429000", None)
    tg_mod._CHAT_NEXT_SEND_AT.pop("-100429000", None)

    notifier = TelegramNotifier()
    cfg = {
        "bot_token": "12345:retry-token",
        "chat_id": "-100429000",
    }
    payload = _sample_payload("discovered")

    with respx.mock(assert_all_called=True) as mock:
        tg_route = mock.post("https://api.telegram.org/bot12345:retry-token/sendMessage").mock(
            side_effect=[
                httpx.Response(
                    429,
                    json={
                        "ok": False,
                        "error_code": 429,
                        "description": "Too Many Requests: retry after 8",
                        "parameters": {"retry_after": 8},
                    },
                ),
                httpx.Response(200, json={"ok": True, "result": {"message_id": 202}}),
            ]
        )
        async with httpx.AsyncClient() as client:
            res = await notifier.send_alert(client, cfg, payload)

    assert res.ok and "#202" in res.detail
    assert tg_route.call_count == 2
    assert len(sleeps) == 1
    assert 8.0 <= sleeps[0] <= 9.0
