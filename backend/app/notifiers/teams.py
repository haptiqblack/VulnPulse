"""Microsoft Teams Workflows Webhook notifier (Adaptive Card v1.4)."""

from __future__ import annotations

from typing import Any

import httpx

from app.models import AlertPayload, ArticlePayload, ChannelConfigField, NotifyResult
from app.notifiers.base import BaseNotifier, safe_link


def _stage_label(payload: AlertPayload) -> str:
    if payload.stage == "test":
        return "TEST ALERT"
    if payload.stage == "kev_upgraded" or payload.is_kev:
        return "CISA KEV ACTIVE EXPLOIT"
    return f"NEW {payload.severity} VULNERABILITY"


def _build_adaptive_card(payload: AlertPayload) -> dict[str, Any]:
    cvss_text = f"{payload.cvss_score:.1f} ({payload.severity})" if payload.cvss_score is not None else payload.severity
    epss_text = (
        f"{payload.epss_score * 100:.1f}% (P{payload.epss_percentile * 100:.0f})"
        if payload.epss_score is not None and payload.epss_percentile is not None
        else "N/A"
    )
    badge_color = "Attention" if (payload.is_kev or payload.severity in {"CRITICAL", "HIGH"}) else "Warning"

    facts = [
        {"title": "CVE ID", "value": payload.cve_id},
        {"title": "Vendor / Product", "value": f"{payload.vendor or 'Unknown'} / {payload.product or 'Unknown'}"},
        {"title": "CVSS", "value": cvss_text},
        {"title": "EPSS", "value": epss_text},
        {"title": "CISA KEV", "value": f"Yes (Due {payload.kev_due_date or 'N/A'})" if payload.is_kev else "No"},
        {"title": "Matched Rules", "value": ", ".join(payload.matched_rules) or "N/A"},
    ]

    body: list[dict[str, Any]] = [
        {
            "type": "TextBlock",
            "text": f"[{_stage_label(payload)}] {payload.cve_id}",
            "weight": "Bolder",
            "size": "Medium",
            "color": badge_color,
            "wrap": True,
        },
        {
            "type": "TextBlock",
            "text": payload.title or payload.cve_id,
            "weight": "Bolder",
            "wrap": True,
        },
        {
            "type": "TextBlock",
            "text": (payload.description or "")[:600],
            "wrap": True,
            "isSubtle": True,
        },
        {
            "type": "FactSet",
            "facts": facts,
        },
    ]

    if payload.is_kev and payload.kev_required_action:
        body.append(
            {
                "type": "TextBlock",
                "text": f"Required Action: {payload.kev_required_action}",
                "wrap": True,
                "weight": "Bolder",
            }
        )

    vuln_url = safe_link(f"{payload.public_url.rstrip('/')}/?cve={payload.cve_id}")
    nvd_url = safe_link(f"https://nvd.nist.gov/vuln/detail/{payload.cve_id}")

    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": body,
                    "actions": [
                        {"type": "Action.OpenUrl", "title": "Open in VulnPulse", "url": vuln_url},
                        {"type": "Action.OpenUrl", "title": "View on NVD", "url": nvd_url},
                    ],
                },
            }
        ],
    }


class TeamsNotifier(BaseNotifier):
    channel_type = "teams"
    display_name = "Microsoft Teams"
    description = "Send formatted Adaptive Cards to a Microsoft Teams Workflows webhook."
    config_fields = [
        ChannelConfigField(
            key="webhook_url",
            label="Workflows Webhook URL",
            type="password",
            required=True,
            secret=True,
            placeholder="https://prod-xx.westus.logic.azure.com:443/workflows/...",
            help="Create a 'Post to a channel when a webhook request is received' workflow in Teams.",
        )
    ]

    async def send_alert(
        self,
        client: httpx.AsyncClient,
        config: dict[str, Any],
        payload: AlertPayload,
    ) -> NotifyResult:
        webhook_url = (config.get("webhook_url") or "").strip()
        if not webhook_url:
            return NotifyResult(ok=False, status="failed", detail="Missing Microsoft Teams webhook URL.")

        card = _build_adaptive_card(payload)
        try:
            resp = await client.post(webhook_url, json=card, follow_redirects=False)
            if 300 <= resp.status_code < 400:
                return NotifyResult(ok=False, status="failed", detail=f"Endpoint redirected (HTTP {resp.status_code}); configure the final URL.")
            if 200 <= resp.status_code < 300:
                return NotifyResult(ok=True, status="sent", detail=f"Teams webhook accepted ({resp.status_code}).")
            return NotifyResult(
                ok=False,
                status="failed",
                detail=f"Teams webhook returned HTTP {resp.status_code}: {resp.text[:200]}",
            )
        except Exception as exc:
            return NotifyResult(ok=False, status="failed", detail=f"Teams request error: {exc}")

    async def send_article(
        self,
        client: httpx.AsyncClient,
        config: dict[str, Any],
        article: ArticlePayload,
    ) -> NotifyResult:
        webhook_url = (config.get("webhook_url") or "").strip()
        if not webhook_url:
            return NotifyResult(ok=False, status="failed", detail="Missing Microsoft Teams webhook URL.")

        label = "[TEST BLOG ALERT]" if article.is_test else "[THREAT BLOG]"
        cve_text = ", ".join(article.cve_ids) if article.cve_ids else "None mentioned"
        card = {
            "type": "message",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "contentUrl": None,
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": [
                            {
                                "type": "TextBlock",
                                "text": f"{label} {article.feed_name}",
                                "weight": "Bolder",
                                "size": "Small",
                                "color": "Accent",
                                "wrap": True,
                            },
                            {
                                "type": "TextBlock",
                                "text": article.title,
                                "weight": "Bolder",
                                "size": "Medium",
                                "wrap": True,
                            },
                            {
                                "type": "TextBlock",
                                "text": (article.summary or "Read the full vendor post for details.")[:600],
                                "wrap": True,
                                "isSubtle": True,
                            },
                            {
                                "type": "FactSet",
                                "facts": [
                                    {"title": "Source", "value": article.feed_name},
                                    {"title": "Category", "value": article.feed_category},
                                    {"title": "Published", "value": article.published_at or "Recent"},
                                    {"title": "Mentioned CVEs", "value": cve_text},
                                ],
                            },
                        ],
                        "actions": [
                            {"type": "Action.OpenUrl", "title": "Read Full Article", "url": safe_link(article.link, safe_link(article.public_url))},
                            {"type": "Action.OpenUrl", "title": "Open in VulnPulse", "url": safe_link(article.public_url)},
                        ],
                    },
                }
            ],
        }

        try:
            resp = await client.post(webhook_url, json=card, follow_redirects=False)
            if 300 <= resp.status_code < 400:
                return NotifyResult(ok=False, status="failed", detail=f"Endpoint redirected (HTTP {resp.status_code}); configure the final URL.")
            if 200 <= resp.status_code < 300:
                return NotifyResult(ok=True, status="sent", detail=f"Teams article delivered ({resp.status_code}).")
            return NotifyResult(ok=False, status="failed", detail=f"Teams HTTP {resp.status_code}: {resp.text[:200]}")
        except Exception as exc:
            return NotifyResult(ok=False, status="failed", detail=f"Teams article error: {exc}")
