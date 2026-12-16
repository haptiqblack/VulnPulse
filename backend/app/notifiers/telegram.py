"""Telegram Bot API notifier supporting CVE alerts and vendor blog articles."""

from __future__ import annotations

import asyncio
import html
import time
from typing import Any

import httpx

from app.models import AlertPayload, ArticlePayload, ChannelConfigField, NotifyResult
from app.notifiers.base import BaseNotifier, safe_link

_MIN_SEND_INTERVAL_SECONDS = 1.1
_MAX_429_RETRIES = 2
_MAX_RETRY_AFTER_SECONDS = 30.0
_CHAT_LOCKS: dict[str, asyncio.Lock] = {}
_CHAT_NEXT_SEND_AT: dict[str, float] = {}


def _parse_retry_after(resp: httpx.Response) -> float:
    try:
        retry_after = (resp.json().get("parameters") or {}).get("retry_after")
        if retry_after is not None:
            return float(retry_after)
    except Exception:
        pass
    header_val = resp.headers.get("Retry-After")
    if header_val:
        try:
            return float(header_val)
        except ValueError:
            pass
    return 5.0


def _is_truthy(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    return str(val or "").strip().lower() in {"1", "true", "yes", "on"}


async def _send_telegram_message(
    client: httpx.AsyncClient,
    config: dict[str, Any],
    html_text: str,
    disable_preview: bool = True,
) -> NotifyResult:
    bot_token = (config.get("bot_token") or "").strip()
    chat_id = (config.get("chat_id") or "").strip()
    if not bot_token or not chat_id:
        return NotifyResult(ok=False, status="failed", detail="Missing Telegram bot_token or chat_id.")

    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    body: dict[str, Any] = {
        "chat_id": chat_id,
        "text": html_text[:4000],
        "parse_mode": "HTML",
        "disable_web_page_preview": disable_preview,
        "disable_notification": _is_truthy(config.get("disable_notification")),
    }

    thread_raw = str(config.get("message_thread_id") or "").strip()
    if thread_raw:
        try:
            body["message_thread_id"] = int(thread_raw)
        except ValueError:
            return NotifyResult(ok=False, status="failed", detail="Telegram message_thread_id must be an integer.")

    try:
        if len(_CHAT_LOCKS) > 500:
            _CHAT_LOCKS.clear()
            _CHAT_NEXT_SEND_AT.clear()
        lock = _CHAT_LOCKS.setdefault(chat_id, asyncio.Lock())
        async with lock:
            for attempt in range(_MAX_429_RETRIES + 1):
                if _MIN_SEND_INTERVAL_SECONDS > 0:
                    wait = _CHAT_NEXT_SEND_AT.get(chat_id, 0.0) - time.monotonic()
                    if wait > 0:
                        await asyncio.sleep(wait)

                resp = await client.post(url, json=body, follow_redirects=False)
                _CHAT_NEXT_SEND_AT[chat_id] = time.monotonic() + _MIN_SEND_INTERVAL_SECONDS

                if resp.status_code == 429:
                    retry_after = _parse_retry_after(resp)
                    if attempt < _MAX_429_RETRIES and retry_after <= _MAX_RETRY_AFTER_SECONDS:
                        delay = max(1.0, float(retry_after)) + 0.25
                        _CHAT_NEXT_SEND_AT[chat_id] = time.monotonic() + delay
                        await asyncio.sleep(delay)
                        continue

                if 300 <= resp.status_code < 400:
                    return NotifyResult(ok=False, status="failed", detail=f"Endpoint redirected (HTTP {resp.status_code}); configure the final URL.")
                if 200 <= resp.status_code < 300:
                    data = resp.json()
                    if data.get("ok"):
                        msg_id = (data.get("result") or {}).get("message_id", "?")
                        return NotifyResult(ok=True, status="sent", detail=f"Telegram delivered (message #{msg_id}).")
                    return NotifyResult(
                        ok=False,
                        status="failed",
                        detail=f"Telegram API rejected request: {data.get('description', 'unknown error')}",
                    )
                return NotifyResult(
                    ok=False,
                    status="failed",
                    detail=f"Telegram HTTP {resp.status_code}: {resp.text[:200]}",
                )
    except Exception as exc:
        return NotifyResult(ok=False, status="failed", detail=f"Telegram request error: {exc}")


class TelegramNotifier(BaseNotifier):
    channel_type = "telegram"
    display_name = "Telegram"
    description = "Send formatted HTML vulnerability and vendor blog alerts via a Telegram Bot."
    config_fields = [
        ChannelConfigField(
            key="bot_token",
            label="Bot Token",
            type="password",
            required=True,
            secret=True,
            placeholder="123456789:ABCdefGHIjklMNOpqrSTUvwxYZ",
            help="Create a bot with @BotFather and paste the HTTP API token.",
        ),
        ChannelConfigField(
            key="chat_id",
            label="Chat / Channel ID",
            type="text",
            required=True,
            placeholder="-1001234567890 or @channelname",
            help="Target user, group, or channel ID where the bot has permission to post.",
        ),
        ChannelConfigField(
            key="message_thread_id",
            label="Topic Thread ID (Optional)",
            type="text",
            required=False,
            placeholder="Optional forum topic ID",
            help="For Telegram Supergroups with Topics enabled.",
        ),
        ChannelConfigField(
            key="disable_notification",
            label="Silent Delivery",
            type="select",
            required=False,
            default="false",
            options=["false", "true"],
            help="Send messages silently without triggering notification sounds.",
        ),
    ]

    async def send_alert(
        self,
        client: httpx.AsyncClient,
        config: dict[str, Any],
        payload: AlertPayload,
    ) -> NotifyResult:
        if payload.stage == "test":
            badge = "🧪 TEST ALERT"
        elif payload.stage == "kev_upgraded" or payload.is_kev:
            badge = "🚨 CISA KEV ACTIVE EXPLOIT"
        else:
            badge = f"⚠️ {payload.severity} VULNERABILITY"

        cvss_text = (
            f"{payload.cvss_score:.1f} ({payload.severity})"
            if payload.cvss_score is not None
            else payload.severity
        )
        epss_text = (
            f"{payload.epss_score * 100:.1f}% (P{payload.epss_percentile * 100:.0f})"
            if payload.epss_score is not None and payload.epss_percentile is not None
            else "N/A"
        )
        app_url = safe_link(f"{payload.public_url.rstrip('/')}/?cve={payload.cve_id}")
        nvd_url = safe_link(f"https://nvd.nist.gov/vuln/detail/{payload.cve_id}")

        lines = [
            f"<b>{html.escape(badge)} — {html.escape(payload.cve_id)}</b>",
            f"<b>{html.escape(payload.title or payload.cve_id)}</b>",
            "",
            f"<b>Vendor / Product:</b> {html.escape(payload.vendor or 'Unknown')} / {html.escape(payload.product or 'Unknown')}",
            f"<b>CVSS:</b> {html.escape(cvss_text)}  |  <b>EPSS:</b> {html.escape(epss_text)}",
            f"<b>CISA KEV:</b> {'Yes (Due ' + html.escape(payload.kev_due_date or 'N/A') + ')' if payload.is_kev else 'No'}",
            f"<b>Matched Rules:</b> {html.escape(', '.join(payload.matched_rules) or 'N/A')}",
        ]
        if payload.is_kev and payload.kev_required_action:
            lines.append(f"<b>Required Action:</b> {html.escape(payload.kev_required_action)}")
        if payload.description:
            lines.extend(["", html.escape(payload.description[:600])])
        lines.extend(
            [
                "",
                f'<a href="{html.escape(app_url, quote=True)}">Open in VulnPulse</a>  •  '
                f'<a href="{html.escape(nvd_url, quote=True)}">View on NVD</a>',
            ]
        )
        return await _send_telegram_message(client, config, "\n".join(lines), disable_preview=True)

    async def send_article(
        self,
        client: httpx.AsyncClient,
        config: dict[str, Any],
        article: ArticlePayload,
    ) -> NotifyResult:
        badge = "🧪 TEST BLOG ALERT" if article.is_test else "📰 THREAT BLOG"
        cves = ", ".join(article.cve_ids) if article.cve_ids else "None mentioned"
        article_url = safe_link(article.link, safe_link(article.public_url))
        app_url = safe_link(article.public_url)

        lines = [
            f"<b>{html.escape(badge)} — {html.escape(article.feed_name)}</b>",
            f"<b>{html.escape(article.title)}</b>",
            "",
            html.escape((article.summary or "Read the full vendor post for details.")[:600]),
            "",
            f"<b>Mentioned CVEs:</b> {html.escape(cves)}",
            f'<a href="{html.escape(article_url, quote=True)}">Read Full Article</a>  •  '
            f'<a href="{html.escape(app_url, quote=True)}">Open in VulnPulse</a>',
        ]
        return await _send_telegram_message(client, config, "\n".join(lines), disable_preview=False)
