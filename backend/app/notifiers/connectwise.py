"""ConnectWise Manage / PSA REST API notifier with CVE ticket deduplication."""

from __future__ import annotations

import base64
import re
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from app.models import AlertPayload, ChannelConfigField, NotifyResult
from app.notifiers.base import BaseNotifier, safe_link

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_PLACEHOLDER_RE = re.compile(r"\{([a-z_]+)\}")

DEFAULT_TITLE_TEMPLATE = "[{severity}] {cve_id} - {vendor} {product}"
DEFAULT_DESCRIPTION_TEMPLATE = (
    "CVE: {cve_id}\n"
    "CVSS: {cvss} | EPSS: {epss} | CISA KEV: {is_kev}\n"
    "Matched Rules: {matched_rules}\n"
    "KEV Due Date: {kev_due_date}\n"
    "Required Action: {kev_required_action}\n\n"
    "Description:\n{description}\n\n"
    "VulnPulse Link: {vulnpulse_url}\n"
    "NVD Link: {nvd_url}"
)
DEFAULT_INITIAL_INTERNAL_NOTE_TEMPLATE = ""
DEFAULT_KEV_NOTE_TEMPLATE = (
    "[VulnPulse] {cve_id} has been ADDED TO CISA KEV.\n"
    "Due Date: {kev_due_date}\n"
    "Required Action: {kev_required_action}"
)
DEFAULT_RESOLVED_NOTE_TEMPLATE = "[VulnPulse] {cve_id} was marked RESOLVED in VulnPulse. Closing linked ticket."
DEFAULT_IGNORED_NOTE_TEMPLATE = (
    "[VulnPulse] {cve_id} was marked IGNORED / NOT APPLICABLE in VulnPulse. Closing linked ticket."
)
DEFAULT_ACKNOWLEDGED_NOTE_TEMPLATE = "[VulnPulse] {cve_id} was marked ACKNOWLEDGED in VulnPulse."
DEFAULT_BLOG_MENTION_NOTE_TEMPLATE = (
    "[VulnPulse] New {feed_name} research mentions {cve_id}:\n"
    "{article_title}\n"
    "{article_url}\n\n"
    "{article_summary}"
)


def render_cw_template(template: str, context: dict[str, str]) -> str:
    """Safely substitute {placeholder} tokens from a flat string dictionary."""
    if not template:
        return ""

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key in context:
            return str(context[key])
        return match.group(0)

    return _PLACEHOLDER_RE.sub(_replace, template)


def build_payload_template_context(payload: AlertPayload, cve_id: str) -> dict[str, str]:
    cvss_text = f"{payload.cvss_score:.1f} ({payload.severity})" if payload.cvss_score is not None else payload.severity
    epss_text = f"{payload.epss_score * 100:.1f}%" if payload.epss_score is not None else "N/A"
    app_link = safe_link(f"{payload.public_url.rstrip('/')}/?cve={cve_id}")
    return {
        "cve_id": cve_id,
        "severity": payload.severity or "UNKNOWN",
        "vendor": payload.vendor or "Vendor",
        "product": payload.product or "",
        "title": payload.title or "",
        "description": payload.description or "",
        "cvss": cvss_text,
        "epss": epss_text,
        "is_kev": "YES" if payload.is_kev else "No",
        "matched_rules": ", ".join(payload.matched_rules) or "N/A",
        "kev_due_date": payload.kev_due_date or "N/A",
        "kev_required_action": payload.kev_required_action or "Review vendor advisory and patch.",
        "vulnpulse_url": app_link,
        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }


def _cw_headers(config: dict[str, Any]) -> dict[str, str]:
    company_id = (config.get("company_id") or "").strip()
    public_key = (config.get("public_key") or "").strip()
    private_key = (config.get("private_key") or "").strip()
    client_id = (config.get("client_id") or "").strip()

    raw_token = f"{company_id}+{public_key}:{private_key}".encode("utf-8")
    b64 = base64.b64encode(raw_token).decode("ascii")

    return {
        "Authorization": f"Basic {b64}",
        "clientId": client_id,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def _api_base(config: dict[str, Any]) -> str:
    site = (config.get("site_url") or "").strip().rstrip("/")
    return f"{site}/v4_6_release/apis/3.0"


def _build_ticket_web_url(site_url: str, ticket_id: int) -> str:
    """Build a validated ConnectWise Manage ticket web link."""
    parts = urlsplit((site_url or "").strip())
    if not parts.scheme or not parts.netloc or not ticket_id:
        return ""
    origin = f"{parts.scheme}://{parts.netloc}"
    return safe_link(
        f"{origin}/v4_6_release/services/system_io/Service/fv_sr100_request.rails?service_recid={int(ticket_id)}"
    )


class ConnectWiseNotifier(BaseNotifier):
    channel_type = "connectwise"
    display_name = "ConnectWise PSA"
    description = "Search existing service tickets for a CVE before creating or escalating a PSA ticket."
    destination_keys = ["site_url"]
    config_fields = [
        ChannelConfigField(
            key="site_url",
            label="Site URL",
            type="text",
            required=True,
            placeholder="https://api-na.myconnectwise.net",
            section="Connection & Auth",
        ),
        ChannelConfigField(
            key="company_id",
            label="Company ID",
            type="text",
            required=True,
            placeholder="mycompany",
            section="Connection & Auth",
        ),
        ChannelConfigField(
            key="public_key",
            label="API Public Key",
            type="text",
            required=True,
            section="Connection & Auth",
        ),
        ChannelConfigField(
            key="private_key",
            label="API Private Key",
            type="password",
            required=True,
            secret=True,
            section="Connection & Auth",
        ),
        ChannelConfigField(
            key="client_id",
            label="ConnectWise Client ID",
            type="text",
            required=True,
            section="Connection & Auth",
        ),
        ChannelConfigField(
            key="board_name",
            label="Service Board Name",
            type="text",
            required=True,
            placeholder="Security Operations",
            section="Ticket Creation Defaults",
        ),
        ChannelConfigField(
            key="company_identifier",
            label="Ticket Company Identifier",
            type="text",
            required=True,
            placeholder="InternalIT",
            section="Ticket Creation Defaults",
        ),
        ChannelConfigField(
            key="priority_name",
            label="Default Priority Name (Optional)",
            type="text",
            required=False,
            placeholder="Priority 2 - High",
            section="Ticket Creation Defaults",
        ),
        ChannelConfigField(
            key="type_name",
            label="Ticket Type (Optional)",
            type="text",
            required=False,
            placeholder="Security",
            help="Applied only when creating a new ConnectWise ticket.",
            section="Ticket Creation Defaults",
        ),
        ChannelConfigField(
            key="subtype_name",
            label="Ticket Subtype (Optional)",
            type="text",
            required=False,
            placeholder="Vulnerability",
            help="Applied only when creating a new ConnectWise ticket.",
            section="Ticket Creation Defaults",
        ),
        ChannelConfigField(
            key="item_name",
            label="Ticket Item (Optional)",
            type="text",
            required=False,
            placeholder="CVE Alert",
            help="Applied only when creating a new ConnectWise ticket.",
            section="Ticket Creation Defaults",
        ),
        ChannelConfigField(
            key="auto_create_mode",
            label="Auto-Create Ticket Mode",
            type="select",
            required=False,
            default="manual",
            options=["manual", "kev_only", "kev_or_trending", "routed_rules"],
            help="Controls when ConnectWise tickets are created automatically during polls. Manual creation from a CVE drawer is always available.",
            section="Ticket Creation Policy",
        ),
        ChannelConfigField(
            key="max_tickets_per_poll",
            label="Max Auto-Tickets Per Poll",
            type="number",
            required=False,
            default=5,
            help="Safety cap (1–50) limiting how many ConnectWise tickets can be auto-created in a single sync run.",
            section="Ticket Creation Policy",
        ),
        ChannelConfigField(
            key="two_way_sync",
            label="Enable Two-Way Status Sync",
            type="checkbox",
            required=False,
            default=True,
            help="Sync ticket closures from ConnectWise back to VulnPulse and push VulnPulse closures/acknowledgements to ConnectWise.",
            section="Two-Way Sync Rules",
        ),
        ChannelConfigField(
            key="closed_status_name",
            label="Closed Ticket Status Name",
            type="text",
            required=False,
            placeholder="Closed",
            help="ConnectWise status applied when a CVE is marked Resolved or Ignored in VulnPulse.",
            section="Two-Way Sync Rules",
        ),
        ChannelConfigField(
            key="acknowledged_status_name",
            label="Acknowledged Ticket Status Name (Optional)",
            type="text",
            required=False,
            placeholder="In Progress",
            help="Optional ConnectWise status applied when a CVE is marked Acknowledged in VulnPulse.",
            section="Two-Way Sync Rules",
        ),
        ChannelConfigField(
            key="close_on_ignored",
            label="Close Ticket When Marked Ignored",
            type="checkbox",
            required=False,
            default=True,
            help="When a CVE is marked Ignored in VulnPulse, close the linked ConnectWise ticket using the closed status.",
            section="Two-Way Sync Rules",
        ),
        ChannelConfigField(
            key="post_internal_notes",
            label="Post Internal Notes on Status Updates",
            type="checkbox",
            required=False,
            default=True,
            help="Add an internal analysis note in ConnectWise explaining status changes.",
            section="Two-Way Sync Rules",
        ),
        ChannelConfigField(
            key="append_blog_mentions",
            label="Append New Blog / Advisory Mentions to Open Tickets",
            type="checkbox",
            required=False,
            default=False,
            help="Automatically post new RSS/vendor blog articles mentioning an open ticket's CVE as a technician-only Internal Analysis note until closed.",
            section="Two-Way Sync Rules",
        ),
        ChannelConfigField(
            key="blog_mention_scope",
            label="Blog Mention Sources",
            type="select",
            required=False,
            default="blogs_and_advisories",
            options=["vendor_blogs", "blogs_and_advisories", "all_feeds"],
            help="Choose which feed categories append internal notes to open tickets.",
            section="Two-Way Sync Rules",
        ),
        ChannelConfigField(
            key="title_template",
            label="Ticket Title Template",
            type="text",
            required=False,
            default=DEFAULT_TITLE_TEMPLATE,
            placeholder=DEFAULT_TITLE_TEMPLATE,
            help="Keep {cve_id} in the title so VulnPulse can detect duplicate tickets. Truncated to 100 chars.",
            section="Ticket & Note Templates",
        ),
        ChannelConfigField(
            key="description_template",
            label="Initial Description Template (Discussion)",
            type="text",
            required=False,
            default=DEFAULT_DESCRIPTION_TEMPLATE,
            help="Populates the ConnectWise Discussion / Initial Description field visible to clients/general users.",
            section="Ticket & Note Templates",
        ),
        ChannelConfigField(
            key="initial_internal_note_template",
            label="Initial Internal Note Template (Technicians Only)",
            type="text",
            required=False,
            default=DEFAULT_INITIAL_INTERNAL_NOTE_TEMPLATE,
            help="Optional. When set, posted as an Internal Analysis note right after ticket creation.",
            section="Ticket & Note Templates",
        ),
        ChannelConfigField(
            key="resolved_note_template",
            label="Resolved Internal Note Template",
            type="text",
            required=False,
            default=DEFAULT_RESOLVED_NOTE_TEMPLATE,
            section="Ticket & Note Templates",
        ),
        ChannelConfigField(
            key="ignored_note_template",
            label="Ignored Internal Note Template",
            type="text",
            required=False,
            default=DEFAULT_IGNORED_NOTE_TEMPLATE,
            section="Ticket & Note Templates",
        ),
        ChannelConfigField(
            key="acknowledged_note_template",
            label="Acknowledged Internal Note Template",
            type="text",
            required=False,
            default=DEFAULT_ACKNOWLEDGED_NOTE_TEMPLATE,
            section="Ticket & Note Templates",
        ),
        ChannelConfigField(
            key="blog_mention_note_template",
            label="New Blog / Advisory Mention Internal Note Template",
            type="text",
            required=False,
            default=DEFAULT_BLOG_MENTION_NOTE_TEMPLATE,
            section="Ticket & Note Templates",
        ),
        ChannelConfigField(
            key="kev_note_template",
            label="CISA KEV Escalation Note Template",
            type="text",
            required=False,
            default=DEFAULT_KEV_NOTE_TEMPLATE,
            section="Ticket & Note Templates",
        ),
        ChannelConfigField(
            key="company_sync_types",
            label="Company Types to Sync",
            type="text",
            required=False,
            default=[],
            help="ConnectWise Company Types to sync (e.g., Client, Internal).",
            section="Company Sync",
        ),
        ChannelConfigField(
            key="company_sync_active_only",
            label="Exclude Inactive & Deleted Companies",
            type="checkbox",
            required=False,
            default=True,
            help="Filter out deleted or inactive company statuses during sync.",
            section="Company Sync",
        ),
        ChannelConfigField(
            key="company_sync_all_types",
            label="Sync All Company Types",
            type="checkbox",
            required=False,
            default=False,
            help="Override type filtering and fetch all active ConnectWise companies.",
            section="Company Sync",
        ),
    ]

    async def send_alert(
        self,
        client: httpx.AsyncClient,
        config: dict[str, Any],
        payload: AlertPayload,
    ) -> NotifyResult:
        required = ("site_url", "company_id", "public_key", "private_key", "client_id", "board_name", "company_identifier")
        missing = [k for k in required if not (config.get(k) or "").strip()]
        if missing:
            return NotifyResult(ok=False, status="failed", detail=f"Missing ConnectWise fields: {', '.join(missing)}")

        cve_id = (payload.cve_id or "").strip().upper()
        if not CVE_ID_RE.match(cve_id):
            return NotifyResult(ok=False, status="failed", detail=f"Invalid CVE ID format: {payload.cve_id}")

        base = _api_base(config)
        headers = _cw_headers(config)
        target_company = (config.get("company_identifier") or "").strip()
        if target_company:
            safe_comp = target_company.replace("'", "''")
            condition = quote(f"summary contains '{cve_id}' and company/identifier='{safe_comp}'")
        else:
            condition = quote(f"summary contains '{cve_id}'")
        search_url = f"{base}/service/tickets?conditions={condition}&fields=id,summary,status"

        try:
            search_resp = await client.get(search_url, headers=headers, follow_redirects=False)
            if 300 <= search_resp.status_code < 400:
                return NotifyResult(ok=False, status="failed", detail=f"Endpoint redirected (HTTP {search_resp.status_code}); configure the final URL.")
            search_resp.raise_for_status()
            existing = search_resp.json()
        except Exception as exc:
            return NotifyResult(ok=False, status="failed", detail=f"ConnectWise search failed: {exc}")

        if isinstance(existing, list) and len(existing) > 0:
            ticket_id = existing[0].get("id")
            status_obj = existing[0].get("status")
            ext_status = status_obj.get("name", "") if isinstance(status_obj, dict) else ""
            ext_url = _build_ticket_web_url(config.get("site_url", ""), ticket_id) if ticket_id else ""
            if payload.stage == "kev_upgraded" and ticket_id:
                note_url = f"{base}/service/tickets/{ticket_id}/notes"
                kev_ctx = build_payload_template_context(payload, cve_id)
                if not payload.kev_required_action:
                    kev_ctx["kev_required_action"] = "Apply vendor mitigation immediately."
                kev_tmpl = (config.get("kev_note_template") or "").strip() or DEFAULT_KEV_NOTE_TEMPLATE
                note_body = {
                    "text": render_cw_template(kev_tmpl, kev_ctx),
                    "internalAnalysisFlag": True,
                }
                try:
                    n_resp = await client.post(note_url, headers=headers, json=note_body, follow_redirects=False)
                    if 300 <= n_resp.status_code < 400:
                        return NotifyResult(ok=False, status="failed", detail=f"Endpoint redirected (HTTP {n_resp.status_code}); configure the final URL.")
                    n_resp.raise_for_status()
                    return NotifyResult(
                        ok=True,
                        status="sent",
                        detail=f"Updated existing ConnectWise ticket #{ticket_id} with KEV escalation note.",
                        external_id=int(ticket_id),
                        external_status=str(ext_status),
                        external_url=ext_url,
                    )
                except Exception as exc:
                    return NotifyResult(
                        ok=False,
                        status="failed",
                        detail=f"Found ticket #{ticket_id} but failed to post KEV note: {exc}",
                    )
            return NotifyResult(
                ok=True,
                status="skipped",
                detail=f"Existing ConnectWise ticket #{ticket_id} already tracks {cve_id}; skipped duplicate.",
                external_id=int(ticket_id) if ticket_id is not None else None,
                external_status=str(ext_status),
                external_url=ext_url,
            )

        ctx = build_payload_template_context(payload, cve_id)
        title_tmpl = (config.get("title_template") or "").strip() or DEFAULT_TITLE_TEMPLATE
        summary = render_cw_template(title_tmpl, ctx).strip()[:100]
        if not summary:
            summary = f"[{payload.severity}] {cve_id}"[:100]

        desc_tmpl = (config.get("description_template") or "").strip() or DEFAULT_DESCRIPTION_TEMPLATE
        initial_desc = render_cw_template(desc_tmpl, ctx).strip()

        ticket_body: dict[str, Any] = {
            "summary": summary,
            "board": {"name": config["board_name"].strip()},
            "company": {"identifier": config["company_identifier"].strip()},
            "initialDescription": initial_desc,
        }
        priority_name = (config.get("priority_name") or "").strip()
        if priority_name:
            ticket_body["priority"] = {"name": priority_name}
        type_name = (config.get("type_name") or "").strip()
        if type_name:
            ticket_body["type"] = {"name": type_name}
        subtype_name = (config.get("subtype_name") or "").strip()
        if subtype_name:
            ticket_body["subType"] = {"name": subtype_name}
        item_name = (config.get("item_name") or "").strip()
        if item_name:
            ticket_body["item"] = {"name": item_name}

        try:
            create_resp = await client.post(f"{base}/service/tickets", headers=headers, json=ticket_body, follow_redirects=False)
            if 300 <= create_resp.status_code < 400:
                return NotifyResult(ok=False, status="failed", detail=f"Endpoint redirected (HTTP {create_resp.status_code}); configure the final URL.")
            create_resp.raise_for_status()
            created = create_resp.json()
            created_id = created.get("id")
            status_obj = created.get("status")
            created_status = status_obj.get("name", "") if isinstance(status_obj, dict) else ""
            created_url = _build_ticket_web_url(config.get("site_url", ""), created_id) if created_id else ""
            detail_msg = f"Created ConnectWise ticket #{created_id or '?'} for {cve_id}."

            init_note_tmpl = (config.get("initial_internal_note_template") or "").strip()
            if created_id and init_note_tmpl:
                rendered_init_note = render_cw_template(init_note_tmpl, ctx).strip()
                if rendered_init_note:
                    try:
                        n_resp = await client.post(
                            f"{base}/service/tickets/{int(created_id)}/notes",
                            headers=headers,
                            json={"text": rendered_init_note, "internalAnalysisFlag": True},
                            follow_redirects=False,
                        )
                        if 300 <= n_resp.status_code < 400:
                            detail_msg += f" (Warning: internal note endpoint redirected HTTP {n_resp.status_code}.)"
                        else:
                            n_resp.raise_for_status()
                    except Exception as note_exc:
                        detail_msg += f" (Warning: failed to post initial internal note: {note_exc})"

            return NotifyResult(
                ok=True,
                status="sent",
                detail=detail_msg,
                external_id=int(created_id) if created_id is not None else None,
                external_status=str(created_status),
                external_url=created_url,
            )
        except Exception as exc:
            return NotifyResult(ok=False, status="failed", detail=f"ConnectWise create ticket failed: {exc}")

    async def update_ticket_status(
        self,
        client: httpx.AsyncClient,
        config: dict[str, Any],
        ticket_id: int,
        status_name: str,
        note_text: str = "",
    ) -> tuple[bool, str, str, bool]:
        """Update a ConnectWise ticket status and optionally append an internal note.

        Returns (ok, detail, remote_status, remote_closed).
        """
        required = ("site_url", "company_id", "public_key", "private_key", "client_id")
        missing = [k for k in required if not (config.get(k) or "").strip()]
        if missing:
            return False, f"Missing ConnectWise fields: {', '.join(missing)}", "", False

        target_status = (status_name or "").strip()
        if not target_status:
            return False, "Target ConnectWise status name is empty.", "", False

        base = _api_base(config)
        headers = _cw_headers(config)
        patch_url = f"{base}/service/tickets/{int(ticket_id)}"
        patch_ops = [{"op": "replace", "path": "status", "value": {"name": target_status}}]

        try:
            resp = await client.patch(patch_url, headers=headers, json=patch_ops, follow_redirects=False)
            if 300 <= resp.status_code < 400:
                return False, f"Endpoint redirected (HTTP {resp.status_code}); configure the final URL.", "", False
            resp.raise_for_status()
            updated = resp.json() if resp.content else {}
            status_obj = updated.get("status") if isinstance(updated, dict) else None
            remote_status = (
                str(status_obj.get("name", target_status))
                if isinstance(status_obj, dict)
                else target_status
            )
            remote_closed = bool(updated.get("closedFlag", False)) if isinstance(updated, dict) else False
        except Exception as exc:
            return False, f"ConnectWise status update failed for ticket #{ticket_id}: {exc}", "", False

        if note_text and note_text.strip():
            note_url = f"{base}/service/tickets/{int(ticket_id)}/notes"
            note_body = {
                "text": note_text.strip(),
                "internalAnalysisFlag": True,
            }
            try:
                n_resp = await client.post(note_url, headers=headers, json=note_body, follow_redirects=False)
                if 300 <= n_resp.status_code < 400:
                    return (
                        False,
                        f"Status updated to '{remote_status}', but note endpoint redirected (HTTP {n_resp.status_code}).",
                        remote_status,
                        remote_closed,
                    )
                n_resp.raise_for_status()
            except Exception as exc:
                return (
                    False,
                    f"Status updated to '{remote_status}', but failed to add internal note: {exc}",
                    remote_status,
                    remote_closed,
                )

        return True, f"Updated ConnectWise ticket #{ticket_id} to '{remote_status}'.", remote_status, remote_closed

    async def post_internal_note(
        self,
        client: httpx.AsyncClient,
        config: dict[str, Any],
        ticket_id: int,
        note_text: str,
    ) -> tuple[bool, str]:
        """Post a technician-only internal analysis note onto an existing ConnectWise ticket."""
        required = ("site_url", "company_id", "public_key", "private_key", "client_id")
        missing = [k for k in required if not (config.get(k) or "").strip()]
        if missing:
            return False, f"Missing ConnectWise fields: {', '.join(missing)}"

        cleaned = (note_text or "").strip()
        if not cleaned:
            return False, "Note text is empty."

        base = _api_base(config)
        headers = _cw_headers(config)
        note_url = f"{base}/service/tickets/{int(ticket_id)}/notes"
        note_body = {
            "text": cleaned,
            "internalAnalysisFlag": True,
        }
        try:
            resp = await client.post(note_url, headers=headers, json=note_body, follow_redirects=False)
            if 300 <= resp.status_code < 400:
                return False, f"Note endpoint redirected (HTTP {resp.status_code}); configure the final URL."
            resp.raise_for_status()
            return True, f"Posted internal note to ConnectWise ticket #{ticket_id}."
        except Exception as exc:
            return False, f"ConnectWise note post failed for ticket #{ticket_id}: {exc}"

    async def fetch_tickets_batch(
        self,
        client: httpx.AsyncClient,
        config: dict[str, Any],
        ticket_ids: list[int],
    ) -> dict[int, dict[str, Any]]:
        """Fetch status and closedFlag for a list of ConnectWise ticket IDs."""
        clean_ids = sorted({int(tid) for tid in ticket_ids if tid and int(tid) > 0})
        if not clean_ids:
            return {}

        base = _api_base(config)
        headers = _cw_headers(config)
        results: dict[int, dict[str, Any]] = {}

        for i in range(0, len(clean_ids), 50):
            chunk = clean_ids[i : i + 50]
            id_list = ",".join(str(tid) for tid in chunk)
            condition = quote(f"id in ({id_list})")
            url = f"{base}/service/tickets?conditions={condition}&fields=id,status,closedFlag&pageSize=100"
            resp = await client.get(url, headers=headers, follow_redirects=False)
            if 300 <= resp.status_code < 400:
                raise ValueError(f"Endpoint redirected (HTTP {resp.status_code}); configure the final URL.")
            resp.raise_for_status()
            items = resp.json()
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict) or item.get("id") is None:
                    continue
                tid = int(item["id"])
                status_obj = item.get("status")
                status_name = status_obj.get("name", "") if isinstance(status_obj, dict) else ""
                results[tid] = {
                    "status": str(status_name),
                    "closed": bool(item.get("closedFlag", False)),
                }

        return results

    async def fetch_metadata_options(
        self,
        client: httpx.AsyncClient,
        config: dict[str, Any],
        board_name: str = "",
    ) -> dict[str, Any]:
        """Fetch ConnectWise boards, priorities, statuses, types, subtypes, and items."""
        required = ("site_url", "company_id", "public_key", "private_key", "client_id")
        missing = [k for k in required if not (config.get(k) or "").strip()]
        if missing:
            raise ValueError(f"Enter ConnectWise credentials first ({', '.join(missing)}).")

        base = _api_base(config)
        headers = _cw_headers(config)
        warnings: list[str] = []

        async def _cw_get(path: str) -> list[dict[str, Any]]:
            resp = await client.get(f"{base}{path}", headers=headers, follow_redirects=False)
            if 300 <= resp.status_code < 400:
                raise ValueError(f"Endpoint redirected (HTTP {resp.status_code}); configure the final URL.")
            resp.raise_for_status()
            data = resp.json()
            return data if isinstance(data, list) else []

        boards_raw = await _cw_get("/service/boards?fields=id,name&pageSize=200&orderBy=name asc")
        board_names = [str(b["name"]).strip() for b in boards_raw if isinstance(b, dict) and b.get("name")]

        priority_names: list[str] = []
        try:
            prio_raw = await _cw_get("/service/priorities?fields=id,name&pageSize=100&orderBy=sort asc")
            priority_names = [str(p["name"]).strip() for p in prio_raw if isinstance(p, dict) and p.get("name")]
        except Exception as exc:
            warnings.append(f"Could not load priorities: {exc}")

        company_types: list[dict[str, Any]] = []
        try:
            ct_raw = await _cw_get("/company/companies/types?fields=id,name&pageSize=200&orderBy=name asc")
            seen_ct: set[str] = set()
            for ct in ct_raw:
                if isinstance(ct, dict) and ct.get("id") is not None and ct.get("name"):
                    cname = str(ct["name"]).strip()
                    if cname and cname.lower() not in seen_ct:
                        seen_ct.add(cname.lower())
                        company_types.append({"id": int(ct["id"]), "name": cname})
        except Exception as exc:
            warnings.append(f"Could not load company types: {exc}")

        target_board = (board_name or config.get("board_name") or "").strip()
        board_id: int | None = None
        matched_board_name = ""
        if target_board:
            for b in boards_raw:
                if isinstance(b, dict) and str(b.get("name", "")).strip().lower() == target_board.lower():
                    board_id = int(b["id"])
                    matched_board_name = str(b["name"]).strip()
                    break
        elif len(boards_raw) == 1 and isinstance(boards_raw[0], dict) and boards_raw[0].get("id"):
            board_id = int(boards_raw[0]["id"])
            matched_board_name = str(boards_raw[0].get("name", "")).strip()

        statuses: list[dict[str, Any]] = []
        type_names: list[str] = []
        subtype_names: list[str] = []
        item_names: list[str] = []

        if board_id is not None:
            try:
                st_raw = await _cw_get(f"/service/boards/{board_id}/statuses?fields=id,name,closedStatus&pageSize=200")
                for s in st_raw:
                    if isinstance(s, dict) and s.get("name"):
                        statuses.append({"name": str(s["name"]).strip(), "closed": bool(s.get("closedStatus", False))})
            except Exception as exc:
                warnings.append(f"Could not load statuses for board '{matched_board_name}': {exc}")

            for attr_path, target_list, label in (
                (f"/service/boards/{board_id}/types?fields=id,name&pageSize=200", type_names, "types"),
                (f"/service/boards/{board_id}/subtypes?fields=id,name&pageSize=200", subtype_names, "subtypes"),
                (f"/service/boards/{board_id}/items?fields=id,name&pageSize=200", item_names, "items"),
            ):
                try:
                    raw_items = await _cw_get(attr_path)
                    seen: set[str] = set()
                    for entry in raw_items:
                        if isinstance(entry, dict) and entry.get("name"):
                            val = str(entry["name"]).strip()
                            if val and val not in seen:
                                seen.add(val)
                                target_list.append(val)
                except Exception as exc:
                    warnings.append(f"Could not load {label} for board '{matched_board_name}': {exc}")
        elif target_board:
            warnings.append(f"Board '{target_board}' was not found in ConnectWise.")

        return {
            "boards": board_names,
            "priorities": priority_names,
            "statuses": statuses,
            "closed_statuses": [s["name"] for s in statuses if s["closed"]],
            "types": type_names,
            "subtypes": subtype_names,
            "items": item_names,
            "company_types": company_types,
            "board_found": board_id is not None,
            "selected_board": matched_board_name,
            "warnings": warnings,
        }

    async def fetch_companies(
        self,
        client: httpx.AsyncClient,
        config: dict[str, Any],
        *,
        type_names: list[str] | None = None,
        active_only: bool = True,
    ) -> list[dict[str, Any]]:
        """Fetch ConnectWise companies optionally filtered by company types and active status."""
        required = ("site_url", "company_id", "public_key", "private_key", "client_id")
        missing = [k for k in required if not (config.get(k) or "").strip()]
        if missing:
            raise ValueError(f"Enter ConnectWise credentials first ({', '.join(missing)}).")

        base = _api_base(config)
        headers = _cw_headers(config)

        clean_type_names = [str(t).strip() for t in (type_names or []) if str(t).strip()]
        child_cond = ""
        if clean_type_names:
            type_resp = await client.get(
                f"{base}/company/companies/types",
                params={"fields": "id,name", "pageSize": 200},
                headers=headers,
                follow_redirects=False,
            )
            if 300 <= type_resp.status_code < 400:
                raise ValueError(f"Endpoint redirected (HTTP {type_resp.status_code}); configure the final URL.")
            type_resp.raise_for_status()
            raw_types = type_resp.json()
            name_to_id = {
                str(t.get("name") or "").strip().lower(): int(t["id"])
                for t in (raw_types if isinstance(raw_types, list) else [])
                if isinstance(t, dict) and t.get("id") is not None and t.get("name")
            }

            matched_ids: list[str] = []
            unmatched_names: list[str] = []
            for tname in clean_type_names:
                tid = name_to_id.get(tname.lower())
                if tid is not None:
                    matched_ids.append(str(tid))
                else:
                    escaped = tname.replace("'", "''")
                    unmatched_names.append(f"'{escaped}'")

            clauses: list[str] = []
            if len(matched_ids) == 1:
                clauses.append(f"types/id={matched_ids[0]}")
            elif len(matched_ids) > 1:
                clauses.append(f"types/id in ({','.join(matched_ids)})")
            if len(unmatched_names) == 1:
                clauses.append(f"types/name={unmatched_names[0]}")
            elif len(unmatched_names) > 1:
                clauses.append(f"types/name in ({','.join(unmatched_names)})")
            child_cond = " or ".join(clauses)

        companies: list[dict[str, Any]] = []
        seen_ids: set[int] = set()
        inactive_tokens = ("inactive", "terminated", "former", "canceled", "cancelled", "deleted", "do not")

        for page in range(1, 11):
            params: dict[str, Any] = {
                "fields": "id,identifier,name,status,types,deletedFlag",
                "pageSize": 500,
                "page": page,
                "orderBy": "name asc",
            }
            if active_only:
                params["conditions"] = "deletedFlag=false"
            if child_cond:
                params["childconditions"] = child_cond

            resp = await client.get(
                f"{base}/company/companies",
                params=params,
                headers=headers,
                follow_redirects=False,
            )
            if 300 <= resp.status_code < 400:
                raise ValueError(f"Endpoint redirected (HTTP {resp.status_code}); configure the final URL.")
            resp.raise_for_status()
            batch = resp.json()
            if not isinstance(batch, list) or not batch:
                break

            for row in batch:
                if not isinstance(row, dict) or row.get("id") is None:
                    continue
                cw_id = int(row["id"])
                if cw_id in seen_ids:
                    continue
                ident = str(row.get("identifier") or "").strip()
                cname = str(row.get("name") or "").strip()
                if not ident or not cname:
                    continue
                status_obj = row.get("status") if isinstance(row.get("status"), dict) else {}
                status_name = str(status_obj.get("name") or "").strip()
                deleted_flag = bool(row.get("deletedFlag", False))

                if active_only:
                    if deleted_flag:
                        continue
                    s_low = status_name.lower()
                    if s_low and any(tok in s_low for tok in inactive_tokens):
                        continue

                raw_t = row.get("types")
                types_list = [
                    str(t.get("name") or "").strip()
                    for t in (raw_t if isinstance(raw_t, list) else [])
                    if isinstance(t, dict) and t.get("name")
                ]

                seen_ids.add(cw_id)
                companies.append(
                    {
                        "cw_company_id": cw_id,
                        "identifier": ident,
                        "name": cname,
                        "status_name": status_name,
                        "types": types_list,
                        "deleted_flag": deleted_flag,
                    }
                )
            if len(batch) < 500:
                break
        return companies

    async def send_test(
        self,
        client: httpx.AsyncClient,
        config: dict[str, Any],
        public_url: str,
    ) -> NotifyResult:
        required = ("site_url", "company_id", "public_key", "private_key", "client_id", "board_name")
        missing = [k for k in required if not (config.get(k) or "").strip()]
        if missing:
            return NotifyResult(ok=False, status="failed", detail=f"Missing ConnectWise fields: {', '.join(missing)}")

        base = _api_base(config)
        headers = _cw_headers(config)
        safe_board = config["board_name"].strip().replace("'", "''")
        board_cond = quote(f"name='{safe_board}'")
        try:
            resp = await client.get(f"{base}/service/boards?conditions={board_cond}&fields=id,name", headers=headers, follow_redirects=False)
            if 300 <= resp.status_code < 400:
                return NotifyResult(ok=False, status="failed", detail=f"Endpoint redirected (HTTP {resp.status_code}); configure the final URL.")
            resp.raise_for_status()
            boards = resp.json()
            if isinstance(boards, list) and boards:
                return NotifyResult(
                    ok=True,
                    status="sent",
                    detail=f"ConnectWise API authenticated; verified board '{boards[0].get('name')}' (#{boards[0].get('id')}).",
                )
            return NotifyResult(
                ok=False,
                status="failed",
                detail=f"ConnectWise auth succeeded, but board '{config['board_name']}' was not found.",
            )
        except Exception as exc:
            return NotifyResult(ok=False, status="failed", detail=f"ConnectWise connectivity test failed: {exc}")
