"""SMTP Email notifier supporting immediate alerts and digest mode."""

from __future__ import annotations

import asyncio
import html
import smtplib
import ssl
from email.message import EmailMessage
from typing import Any

import httpx

from app.models import AlertPayload, ArticlePayload, ChannelConfigField, NotifyResult
from app.notifiers.base import BaseNotifier, safe_link
from app.utils.net_guard import assert_safe_host_sync


def build_email_message(config: dict[str, Any], payloads: list[AlertPayload]) -> EmailMessage:
    from_addr = (config.get("from_address") or "").strip()
    raw_to = (config.get("to_addresses") or "").strip()
    recipients = [r.strip() for r in raw_to.split(",") if r.strip()]

    msg = EmailMessage()
    msg["From"] = from_addr
    msg["To"] = ", ".join(recipients)

    if len(payloads) == 1:
        p = payloads[0]
        prefix = "[TEST]" if p.stage == "test" else ("[CISA KEV]" if p.is_kev else f"[{p.severity}]")
        raw_subj = f"{prefix} {p.cve_id}: {p.title[:120]}"
        msg["Subject"] = " ".join(raw_subj.splitlines()).strip()
    else:
        msg["Subject"] = f"[VulnPulse Digest] {len(payloads)} matched vulnerabilities"

    plain_lines: list[str] = []
    html_rows: list[str] = []
    for p in payloads:
        cvss = f"{p.cvss_score:.1f} ({p.severity})" if p.cvss_score is not None else p.severity
        epss = f"{p.epss_score * 100:.1f}%" if p.epss_score is not None else "N/A"
        plain_lines.append(
            f"{p.cve_id} | CVSS: {cvss} | EPSS: {epss} | KEV: {'YES' if p.is_kev else 'No'}\n"
            f"Title: {p.title}\n"
            f"Vendor/Product: {p.vendor or 'Unknown'} / {p.product or 'Unknown'}\n"
            f"Rules: {', '.join(p.matched_rules) or 'N/A'}\n"
            f"Details: {p.description[:400]}\n"
            f"NVD: https://nvd.nist.gov/vuln/detail/{p.cve_id}\n"
            "---"
        )
        kev_badge = '<span style="background:#dc2626;color:#fff;padding:2px 6px;border-radius:4px;font-size:11px;">CISA KEV</span> ' if p.is_kev else ""
        html_rows.append(
            f"""
            <div style="border:1px solid #e5e7eb;border-radius:10px;padding:14px;margin-bottom:12px;background:#ffffff;">
              <div style="font-size:15px;font-weight:600;color:#111827;">
                {kev_badge}<a href="https://nvd.nist.gov/vuln/detail/{html.escape(p.cve_id)}" style="color:#2563eb;text-decoration:none;">{html.escape(p.cve_id)}</a>
                — {html.escape(p.title[:160])}
              </div>
              <div style="font-size:12px;color:#4b5563;margin:6px 0;">
                <strong>CVSS:</strong> {html.escape(cvss)} &nbsp;|&nbsp;
                <strong>EPSS:</strong> {html.escape(epss)} &nbsp;|&nbsp;
                <strong>Vendor/Product:</strong> {html.escape(p.vendor or 'Unknown')} / {html.escape(p.product or 'Unknown')}
              </div>
              <div style="font-size:13px;color:#374151;line-height:1.45;">{html.escape(p.description[:450])}</div>
              <div style="font-size:11px;color:#6b7280;margin-top:8px;">Matched Rules: {html.escape(', '.join(p.matched_rules) or 'N/A')}</div>
            </div>
            """
        )

    msg.set_content("\n".join(plain_lines))
    msg.add_alternative(
        f"""<!DOCTYPE html>
<html>
<body style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f5f5f7;padding:20px;">
  <div style="max-width:640px;margin:0 auto;">
    <h2 style="margin:0 0 14px 0;color:#111827;font-size:18px;">VulnPulse Security Alert</h2>
    {"".join(html_rows)}
  </div>
</body>
</html>""",
        subtype="html",
    )
    return msg


def _send_smtp_sync(config: dict[str, Any], msg: EmailMessage) -> None:
    host = (config.get("host") or "").strip()
    port = int(config.get("port") or 587)
    security = (config.get("security") or "starttls").lower()
    username = (config.get("username") or "").strip()
    password = (config.get("password") or "").strip()

    if security == "none" and (username or password):
        raise ValueError(
            "Refusing to send SMTP credentials over an unencrypted connection; use starttls or ssl."
        )

    assert_safe_host_sync(host, port)
    ctx = ssl.create_default_context()

    if security == "ssl":
        server: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=15, context=ctx)
    else:
        server = smtplib.SMTP(host, port, timeout=15)

    try:
        server.ehlo()
        if security == "starttls":
            server.starttls(context=ctx)
            server.ehlo()
        if username and password:
            server.login(username, password)
        server.send_message(msg)
    finally:
        try:
            server.quit()
        except Exception:
            pass


class SmtpEmailNotifier(BaseNotifier):
    channel_type = "smtp"
    display_name = "Email (SMTP)"
    description = "Send immediate or batched digest vulnerability alerts over SMTP."
    destination_keys = ["host", "port", "security"]
    config_fields = [
        ChannelConfigField(key="host", label="SMTP Host", type="text", required=True, placeholder="smtp.office365.com"),
        ChannelConfigField(key="port", label="SMTP Port", type="number", required=True, default=587),
        ChannelConfigField(
            key="security",
            label="Encryption",
            type="select",
            required=True,
            default="starttls",
            options=["starttls", "ssl", "none"],
        ),
        ChannelConfigField(key="username", label="SMTP Username (Optional)", type="text", required=False),
        ChannelConfigField(key="password", label="SMTP Password (Optional)", type="password", required=False, secret=True),
        ChannelConfigField(key="from_address", label="From Email", type="text", required=True, placeholder="vulnpulse@example.com"),
        ChannelConfigField(key="to_addresses", label="To Emails (comma-separated)", type="text", required=True, placeholder="soc@example.com, it@example.com"),
        ChannelConfigField(
            key="mode",
            label="Delivery Mode",
            type="select",
            required=True,
            default="immediate",
            options=["immediate", "digest"],
        ),
    ]

    async def send_alert(
        self,
        client: httpx.AsyncClient,
        config: dict[str, Any],
        payload: AlertPayload,
    ) -> NotifyResult:
        return await self.send_batch(config, [payload])

    async def send_batch(self, config: dict[str, Any], payloads: list[AlertPayload]) -> NotifyResult:
        host = (config.get("host") or "").strip()
        from_addr = (config.get("from_address") or "").strip()
        to_addr = (config.get("to_addresses") or "").strip()
        if not host or not from_addr or not to_addr:
            return NotifyResult(ok=False, status="failed", detail="Missing required SMTP host, from_address, or to_addresses.")

        msg = build_email_message(config, payloads)
        try:
            await asyncio.to_thread(_send_smtp_sync, config, msg)
            return NotifyResult(
                ok=True,
                status="sent",
                detail=f"SMTP email sent ({len(payloads)} item{'s' if len(payloads) != 1 else ''}) to {to_addr}.",
            )
        except Exception as exc:
            return NotifyResult(ok=False, status="failed", detail=f"SMTP error: {exc}")

    async def send_article(
        self,
        client: httpx.AsyncClient,
        config: dict[str, Any],
        article: ArticlePayload,
    ) -> NotifyResult:
        host = (config.get("host") or "").strip()
        from_addr = (config.get("from_address") or "").strip()
        to_addr = (config.get("to_addresses") or "").strip()
        if not host or not from_addr or not to_addr:
            return NotifyResult(ok=False, status="failed", detail="Missing required SMTP host, from_address, or to_addresses.")

        msg = build_article_email_message(config, article)
        try:
            await asyncio.to_thread(_send_smtp_sync, config, msg)
            return NotifyResult(ok=True, status="sent", detail=f"SMTP article email sent to {to_addr}.")
        except Exception as exc:
            return NotifyResult(ok=False, status="failed", detail=f"SMTP article error: {exc}")


def build_article_email_message(config: dict[str, Any], article: ArticlePayload) -> EmailMessage:
    from_addr = (config.get("from_address") or "").strip()
    raw_to = (config.get("to_addresses") or "").strip()
    recipients = [r.strip() for r in raw_to.split(",") if r.strip()]

    msg = EmailMessage()
    msg["From"] = from_addr
    msg["To"] = ", ".join(recipients)
    prefix = "[TEST BLOG]" if article.is_test else f"[{article.feed_name}]"
    raw_subj = f"{prefix} {article.title[:120]}"
    msg["Subject"] = " ".join(raw_subj.splitlines()).strip()

    cves = ", ".join(article.cve_ids) if article.cve_ids else "None mentioned"
    article_link = safe_link(article.link, safe_link(article.public_url))
    app_link = safe_link(article.public_url)
    msg.set_content(
        f"Source: {article.feed_name} ({article.feed_category})\n"
        f"Title: {article.title}\n"
        f"Published: {article.published_at or 'Recent'}\n"
        f"Mentioned CVEs: {cves}\n\n"
        f"{article.summary}\n\n"
        f"Read Full Article: {article_link}\n"
        f"VulnPulse: {app_link}\n"
    )
    msg.add_alternative(
        f"""<!DOCTYPE html>
<html>
<body style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f5f5f7;padding:20px;">
  <div style="max-width:640px;margin:0 auto;background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:20px;">
    <div style="font-size:12px;font-weight:600;color:#0071e3;text-transform:uppercase;">{html.escape(article.feed_name)}</div>
    <h2 style="margin:6px 0 10px 0;color:#111827;font-size:18px;">{html.escape(article.title)}</h2>
    <p style="font-size:14px;color:#374151;line-height:1.5;">{html.escape(article.summary or 'Read the full vendor post for details.')}</p>
    <p style="font-size:12px;color:#6b7280;"><strong>Mentioned CVEs:</strong> {html.escape(cves)}</p>
    <a href="{html.escape(article_link, quote=True)}" style="display:inline-block;margin-top:8px;padding:8px 14px;background:#0071e3;color:#fff;border-radius:8px;text-decoration:none;font-size:13px;font-weight:500;">Read Full Article</a>
  </div>
</body>
</html>""",
        subtype="html",
    )
    return msg
