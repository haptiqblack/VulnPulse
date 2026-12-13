"""Slack, Discord, and Generic JSON Webhook notifiers."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any

import httpx

from app.models import AlertPayload, ArticlePayload, ChannelConfigField, NotifyResult
from app.notifiers.base import BaseNotifier, safe_link


def _slack_escape(text: str | None) -> str:
    return (
        str(text or "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _severity_color_int(payload: AlertPayload) -> int:
    if payload.is_kev or payload.severity == "CRITICAL":
        return 0xDC2626
    if payload.severity == "HIGH":
        return 0xEA580C
    if payload.severity == "MEDIUM":
        return 0xD97706
    return 0x2563EB


def _summary_metrics(payload: AlertPayload) -> tuple[str, str]:
    cvss = f"{payload.cvss_score:.1f} ({payload.severity})" if payload.cvss_score is not None else payload.severity
    epss = (
        f"{payload.epss_score * 100:.1f}% (P{payload.epss_percentile * 100:.0f})"
        if payload.epss_score is not None and payload.epss_percentile is not None
        else "N/A"
    )
    return cvss, epss


class SlackNotifier(BaseNotifier):
    channel_type = "slack"
    display_name = "Slack"
    description = "Send Block Kit vulnerability alerts to a Slack Incoming Webhook."
    config_fields = [
        ChannelConfigField(
            key="webhook_url",
            label="Slack Webhook URL",
            type="password",
            required=True,
            secret=True,
            placeholder="https://hooks.slack.com/services/T000/B000/XXXX",
        )
    ]

    async def send_alert(
        self,
        client: httpx.AsyncClient,
        config: dict[str, Any],
        payload: AlertPayload,
    ) -> NotifyResult:
        url = (config.get("webhook_url") or "").strip()
        if not url:
            return NotifyResult(ok=False, status="failed", detail="Missing Slack webhook URL.")

        cvss, epss = _summary_metrics(payload)
        prefix = "[TEST]" if payload.stage == "test" else ("[CISA KEV]" if payload.is_kev else "[CVE ALERT]")
        nvd_url = safe_link(f"https://nvd.nist.gov/vuln/detail/{payload.cve_id}")
        app_url = safe_link(f"{payload.public_url.rstrip('/')}/?cve={payload.cve_id}")

        body = {
            "text": f"{prefix} {payload.cve_id}: {payload.title}",
            "blocks": [
                {
                    "type": "header",
                    "text": {"type": "plain_text", "text": f"{prefix} {payload.cve_id}"},
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": f"*{_slack_escape(payload.title)}*\n{_slack_escape((payload.description or '')[:500])}",
                    },
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Vendor / Product:*\n{_slack_escape(payload.vendor or 'Unknown')} / {_slack_escape(payload.product or 'Unknown')}"},
                        {"type": "mrkdwn", "text": f"*CVSS / Severity:*\n{_slack_escape(cvss)}"},
                        {"type": "mrkdwn", "text": f"*EPSS:*\n{_slack_escape(epss)}"},
                        {"type": "mrkdwn", "text": f"*Matched Rules:*\n{_slack_escape(', '.join(payload.matched_rules) or 'N/A')}"},
                    ],
                },
                {
                    "type": "context",
                    "elements": [
                        {"type": "mrkdwn", "text": f"<{_slack_escape(app_url)}|Open in VulnPulse>  |  <{_slack_escape(nvd_url)}|View on NVD>"}
                    ],
                },
            ],
        }

        try:
            resp = await client.post(url, json=body, follow_redirects=False)
            if 300 <= resp.status_code < 400:
                return NotifyResult(ok=False, status="failed", detail=f"Endpoint redirected (HTTP {resp.status_code}); configure the final URL.")
            if 200 <= resp.status_code < 300:
                return NotifyResult(ok=True, status="sent", detail=f"Slack delivered ({resp.status_code}).")
            return NotifyResult(ok=False, status="failed", detail=f"Slack HTTP {resp.status_code}: {resp.text[:200]}")
        except Exception as exc:
            return NotifyResult(ok=False, status="failed", detail=f"Slack error: {exc}")

    async def send_article(
        self,
        client: httpx.AsyncClient,
        config: dict[str, Any],
        article: ArticlePayload,
    ) -> NotifyResult:
        url = (config.get("webhook_url") or "").strip()
        if not url:
            return NotifyResult(ok=False, status="failed", detail="Missing Slack webhook URL.")

        prefix = "[TEST BLOG]" if article.is_test else f"[{article.feed_name}]"
        cves = ", ".join(article.cve_ids) if article.cve_ids else "None"
        article_link = safe_link(article.link, safe_link(article.public_url))
        app_link = safe_link(article.public_url)
        body = {
            "text": f"{prefix} {article.title}",
            "blocks": [
                {"type": "header", "text": {"type": "plain_text", "text": f"{prefix} {article.title[:140]}"}},
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": _slack_escape((article.summary or "Read the full vendor post.")[:600])},
                },
                {
                    "type": "context",
                    "elements": [
                        {
                            "type": "mrkdwn",
                            "text": f"*CVEs:* {_slack_escape(cves)}  |  <{_slack_escape(article_link)}|Read Full Article>  |  <{_slack_escape(app_link)}|VulnPulse>",
                        }
                    ],
                },
            ],
        }
        try:
            resp = await client.post(url, json=body, follow_redirects=False)
            if 300 <= resp.status_code < 400:
                return NotifyResult(ok=False, status="failed", detail=f"Endpoint redirected (HTTP {resp.status_code}); configure the final URL.")
            if 200 <= resp.status_code < 300:
                return NotifyResult(ok=True, status="sent", detail=f"Slack article delivered ({resp.status_code}).")
            return NotifyResult(ok=False, status="failed", detail=f"Slack HTTP {resp.status_code}: {resp.text[:200]}")
        except Exception as exc:
            return NotifyResult(ok=False, status="failed", detail=f"Slack article error: {exc}")


class DiscordNotifier(BaseNotifier):
    channel_type = "discord"
    display_name = "Discord"
    description = "Send rich vulnerability embeds to a Discord channel webhook."
    config_fields = [
        ChannelConfigField(
            key="webhook_url",
            label="Discord Webhook URL",
            type="password",
            required=True,
            secret=True,
            placeholder="https://discord.com/api/webhooks/...",
        )
    ]

    async def send_alert(
        self,
        client: httpx.AsyncClient,
        config: dict[str, Any],
        payload: AlertPayload,
    ) -> NotifyResult:
        url = (config.get("webhook_url") or "").strip()
        if not url:
            return NotifyResult(ok=False, status="failed", detail="Missing Discord webhook URL.")

        cvss, epss = _summary_metrics(payload)
        badge = "TEST" if payload.stage == "test" else ("CISA KEV" if payload.is_kev else payload.severity)
        body = {
            "username": "VulnPulse",
            "allowed_mentions": {"parse": []},
            "embeds": [
                {
                    "title": f"[{badge}] {payload.cve_id} — {payload.title[:160]}",
                    "description": (payload.description or "")[:600],
                    "url": safe_link(f"https://nvd.nist.gov/vuln/detail/{payload.cve_id}"),
                    "color": _severity_color_int(payload),
                    "fields": [
                        {"name": "Vendor / Product", "value": f"{payload.vendor or 'Unknown'} / {payload.product or 'Unknown'}", "inline": True},
                        {"name": "CVSS", "value": cvss, "inline": True},
                        {"name": "EPSS", "value": epss, "inline": True},
                        {"name": "CISA KEV", "value": f"Yes (Due {payload.kev_due_date or 'N/A'})" if payload.is_kev else "No", "inline": True},
                        {"name": "Matched Rules", "value": ", ".join(payload.matched_rules) or "N/A", "inline": False},
                    ],
                    "footer": {"text": f"VulnPulse • Stage: {payload.stage}"},
                }
            ],
        }

        try:
            resp = await client.post(url, json=body, follow_redirects=False)
            if 300 <= resp.status_code < 400:
                return NotifyResult(ok=False, status="failed", detail=f"Endpoint redirected (HTTP {resp.status_code}); configure the final URL.")
            if 200 <= resp.status_code < 300:
                return NotifyResult(ok=True, status="sent", detail=f"Discord delivered ({resp.status_code}).")
            return NotifyResult(ok=False, status="failed", detail=f"Discord HTTP {resp.status_code}: {resp.text[:200]}")
        except Exception as exc:
            return NotifyResult(ok=False, status="failed", detail=f"Discord error: {exc}")

    async def send_article(
        self,
        client: httpx.AsyncClient,
        config: dict[str, Any],
        article: ArticlePayload,
    ) -> NotifyResult:
        url = (config.get("webhook_url") or "").strip()
        if not url:
            return NotifyResult(ok=False, status="failed", detail="Missing Discord webhook URL.")

        badge = "[TEST] " if article.is_test else ""
        body = {
            "username": "VulnPulse",
            "allowed_mentions": {"parse": []},
            "embeds": [
                {
                    "title": f"{badge}{article.title[:220]}",
                    "description": (article.summary or "")[:600],
                    "url": safe_link(article.link, safe_link(article.public_url)),
                    "color": 0x0071E3,
                    "fields": [
                        {"name": "Vendor / Source", "value": article.feed_name, "inline": True},
                        {"name": "Mentioned CVEs", "value": ", ".join(article.cve_ids) or "None", "inline": True},
                    ],
                    "footer": {"text": f"VulnPulse • {article.feed_category}"},
                }
            ],
        }
        try:
            resp = await client.post(url, json=body, follow_redirects=False)
            if 300 <= resp.status_code < 400:
                return NotifyResult(ok=False, status="failed", detail=f"Endpoint redirected (HTTP {resp.status_code}); configure the final URL.")
            if 200 <= resp.status_code < 300:
                return NotifyResult(ok=True, status="sent", detail=f"Discord article delivered ({resp.status_code}).")
            return NotifyResult(ok=False, status="failed", detail=f"Discord HTTP {resp.status_code}: {resp.text[:200]}")
        except Exception as exc:
            return NotifyResult(ok=False, status="failed", detail=f"Discord article error: {exc}")


_RESERVED_WEBHOOK_HEADERS = {
    "host",
    "content-length",
    "transfer-encoding",
    "content-type",
    "x-vulnpulse-signature",
    "x-vulnpulse-timestamp",
}


class GenericWebhookNotifier(BaseNotifier):
    channel_type = "webhook"
    display_name = "Generic Webhook"
    description = "POST structured JSON payloads to any custom HTTP endpoint with optional HMAC signing."
    destination_keys = ["webhook_url", "custom_header_name"]
    config_fields = [
        ChannelConfigField(
            key="webhook_url",
            label="Endpoint URL",
            type="text",
            required=True,
            placeholder="https://automation.example.com/hooks/vulnpulse",
        ),
        ChannelConfigField(
            key="secret",
            label="HMAC-SHA256 Secret (Optional)",
            type="password",
            required=False,
            secret=True,
            placeholder="Optional signing key for X-VulnPulse-Signature",
        ),
        ChannelConfigField(
            key="custom_header_name",
            label="Custom Header Name (Optional)",
            type="text",
            required=False,
            placeholder="Authorization",
        ),
        ChannelConfigField(
            key="custom_header_value",
            label="Custom Header Value (Optional)",
            type="password",
            required=False,
            secret=True,
            placeholder="Bearer ...",
        ),
    ]

    async def send_alert(
        self,
        client: httpx.AsyncClient,
        config: dict[str, Any],
        payload: AlertPayload,
    ) -> NotifyResult:
        url = (config.get("webhook_url") or "").strip()
        if not url:
            return NotifyResult(ok=False, status="failed", detail="Missing webhook URL.")

        event = {
            "source": "vulnpulse",
            "stage": payload.stage,
            "cve_id": payload.cve_id,
            "title": payload.title,
            "description": payload.description,
            "vendor": payload.vendor,
            "product": payload.product,
            "cvss_score": payload.cvss_score,
            "severity": payload.severity,
            "epss_score": payload.epss_score,
            "epss_percentile": payload.epss_percentile,
            "is_kev": payload.is_kev,
            "kev_due_date": payload.kev_due_date,
            "kev_required_action": payload.kev_required_action,
            "kev_known_ransomware": payload.kev_known_ransomware,
            "matched_rules": payload.matched_rules,
            "references": [safe_link(r, "") for r in payload.references if safe_link(r, "")],
            "vulnpulse_url": safe_link(f"{payload.public_url.rstrip('/')}/?cve={payload.cve_id}"),
            "published_at": payload.published_at,
        }
        raw_body = json.dumps(event, separators=(",", ":"), sort_keys=True).encode("utf-8")
        headers = {"Content-Type": "application/json"}

        secret = (config.get("secret") or "").strip()
        if secret:
            ts = str(int(time.time()))
            signed_payload = f"{ts}.".encode("ascii") + raw_body
            sig = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
            headers["X-VulnPulse-Timestamp"] = ts
            headers["X-VulnPulse-Signature"] = f"sha256={sig}"

        header_name = (config.get("custom_header_name") or "").strip()
        header_val = (config.get("custom_header_value") or "").strip()
        if header_name and header_val and header_name.lower() not in _RESERVED_WEBHOOK_HEADERS:
            headers[header_name] = header_val

        try:
            resp = await client.post(url, content=raw_body, headers=headers, follow_redirects=False)
            if 300 <= resp.status_code < 400:
                return NotifyResult(ok=False, status="failed", detail=f"Endpoint redirected (HTTP {resp.status_code}); configure the final URL.")
            if 200 <= resp.status_code < 300:
                return NotifyResult(ok=True, status="sent", detail=f"Webhook delivered ({resp.status_code}).")
            return NotifyResult(ok=False, status="failed", detail=f"Webhook HTTP {resp.status_code}: {resp.text[:200]}")
        except Exception as exc:
            return NotifyResult(ok=False, status="failed", detail=f"Webhook error: {exc}")

    async def send_article(
        self,
        client: httpx.AsyncClient,
        config: dict[str, Any],
        article: ArticlePayload,
    ) -> NotifyResult:
        url = (config.get("webhook_url") or "").strip()
        if not url:
            return NotifyResult(ok=False, status="failed", detail="Missing webhook URL.")

        event = {
            "source": "vulnpulse",
            "event_type": "article",
            "is_test": article.is_test,
            "feed_name": article.feed_name,
            "feed_category": article.feed_category,
            "title": article.title,
            "summary": article.summary,
            "link": safe_link(article.link, ""),
            "published_at": article.published_at,
            "cve_ids": article.cve_ids,
            "vulnpulse_url": safe_link(article.public_url),
        }
        raw_body = json.dumps(event, separators=(",", ":"), sort_keys=True).encode("utf-8")
        headers = {"Content-Type": "application/json"}

        secret = (config.get("secret") or "").strip()
        if secret:
            ts = str(int(time.time()))
            signed_payload = f"{ts}.".encode("ascii") + raw_body
            sig = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
            headers["X-VulnPulse-Timestamp"] = ts
            headers["X-VulnPulse-Signature"] = f"sha256={sig}"

        header_name = (config.get("custom_header_name") or "").strip()
        header_val = (config.get("custom_header_value") or "").strip()
        if header_name and header_val and header_name.lower() not in _RESERVED_WEBHOOK_HEADERS:
            headers[header_name] = header_val

        try:
            resp = await client.post(url, content=raw_body, headers=headers, follow_redirects=False)
            if 300 <= resp.status_code < 400:
                return NotifyResult(ok=False, status="failed", detail=f"Endpoint redirected (HTTP {resp.status_code}); configure the final URL.")
            if 200 <= resp.status_code < 300:
                return NotifyResult(ok=True, status="sent", detail=f"Webhook article delivered ({resp.status_code}).")
            return NotifyResult(ok=False, status="failed", detail=f"Webhook HTTP {resp.status_code}: {resp.text[:200]}")
        except Exception as exc:
            return NotifyResult(ok=False, status="failed", detail=f"Webhook article error: {exc}")
