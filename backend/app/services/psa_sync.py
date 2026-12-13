"""Two-way synchronization between VulnPulse triage statuses and ConnectWise PSA tickets."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from app.database import Database, parse_json_list, utc_now_iso
from app.models import AlertPayload, PsaTicketLinkOut
from app.notifiers import decrypt_channel_config
from app.notifiers.base import safe_link
from app.notifiers.connectwise import (
    DEFAULT_ACKNOWLEDGED_NOTE_TEMPLATE,
    DEFAULT_BLOG_MENTION_NOTE_TEMPLATE,
    DEFAULT_IGNORED_NOTE_TEMPLATE,
    DEFAULT_RESOLVED_NOTE_TEMPLATE,
    ConnectWiseNotifier,
    _build_ticket_web_url,
    render_cw_template,
)
from app.services.ninjaone import match_cve_to_ninjaone_orgs
from app.utils.redact import redact_secrets

logger = logging.getLogger("vulnpulse.psa_sync")

_cw_notifier = ConnectWiseNotifier()


def _bool_cfg(config: dict[str, Any], key: str, default: bool = True) -> bool:
    val = config.get(key, default)
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.strip().lower() not in ("false", "0", "no", "off")
    return bool(val)


def _is_two_way_enabled(config: dict[str, Any]) -> bool:
    return _bool_cfg(config, "two_way_sync", True)


async def upsert_ticket_link(
    db: Database,
    cve_id: str,
    channel_id: int,
    ticket_id: int,
    *,
    company_identifier: str = "",
    company_name: str = "",
    ticket_url: str = "",
    remote_status: str = "",
    remote_closed: bool = False,
    provider: str = "connectwise",
) -> None:
    """Create or update a link between a VulnPulse CVE and a PSA ticket (scoped by company_identifier)."""
    cid = cve_id.strip().upper()
    comp_id = (company_identifier or "").strip()
    comp_name = (company_name or "").strip()
    now = utc_now_iso()
    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO psa_ticket_links (
                cve_id, channel_id, provider, company_identifier, company_name,
                ticket_id, ticket_url, remote_status, remote_closed, last_synced_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cve_id, channel_id, company_identifier) DO UPDATE SET
                ticket_id = excluded.ticket_id,
                company_name = COALESCE(NULLIF(excluded.company_name, ''), psa_ticket_links.company_name),
                ticket_url = COALESCE(NULLIF(excluded.ticket_url, ''), psa_ticket_links.ticket_url),
                remote_status = COALESCE(NULLIF(excluded.remote_status, ''), psa_ticket_links.remote_status),
                remote_closed = excluded.remote_closed,
                last_synced_at = excluded.last_synced_at
            """,
            (
                cid,
                int(channel_id),
                provider,
                comp_id,
                comp_name,
                int(ticket_id),
                ticket_url or "",
                remote_status or "",
                1 if remote_closed else 0,
                now,
                now,
            ),
        )
        promoted_status = "resolved" if remote_closed else "open"
        await conn.execute(
            "UPDATE vulnerabilities SET status = ?, updated_at = ? WHERE cve_id = ? AND status = 'catalog'",
            (promoted_status, now, cid),
        )
        await conn.commit()


async def get_ticket_links_map(db: Database, cve_ids: list[str]) -> dict[str, list[PsaTicketLinkOut]]:
    """Batch-load PSA ticket links for a list of CVE IDs."""
    clean_cves = sorted({c.strip().upper() for c in cve_ids if c and c.strip()})
    if not clean_cves:
        return {}

    placeholders = ",".join("?" for _ in clean_cves)
    result: dict[str, list[PsaTicketLinkOut]] = {c: [] for c in clean_cves}
    async with db.connect() as conn:
        cur = await conn.execute(
            f"""
            SELECT p.*, COALESCE(nc.name, 'ConnectWise PSA') AS channel_name
            FROM psa_ticket_links p
            LEFT JOIN notification_channels nc ON nc.id = p.channel_id
            WHERE p.cve_id IN ({placeholders})
            ORDER BY p.id ASC
            """,
            clean_cves,
        )
        for row in await cur.fetchall():
            link = PsaTicketLinkOut(
                provider=row["provider"],
                channel_id=int(row["channel_id"]),
                channel_name=row["channel_name"],
                company_identifier=row["company_identifier"] or "",
                company_name=row["company_name"] or "",
                ticket_id=int(row["ticket_id"]),
                ticket_url=row["ticket_url"],
                remote_status=row["remote_status"],
                remote_closed=bool(row["remote_closed"]),
                last_synced_at=row["last_synced_at"],
            )
            result.setdefault(row["cve_id"], []).append(link)
    return result


async def sync_vuln_status_to_psa(
    db: Database,
    client: httpx.AsyncClient,
    cve_id: str,
    new_status: str,
    *,
    reason: str = "",
    actor: str = "",
) -> list[dict[str, Any]]:
    """Push a VulnPulse triage status change to linked ConnectWise tickets.

    Never reopens closed tickets: setting status to 'open' is an intentional no-op.
    """
    status_norm = (new_status or "").strip().lower()
    if status_norm == "open":
        return []

    cid = cve_id.strip().upper()
    async with db.connect() as conn:
        cur = await conn.execute(
            """
            SELECT p.id AS link_id, p.channel_id, p.ticket_id, p.remote_closed,
                   nc.name AS channel_name, nc.channel_type, nc.config_json
            FROM psa_ticket_links p
            JOIN notification_channels nc ON nc.id = p.channel_id
            WHERE p.cve_id = ? AND nc.channel_type = 'connectwise' AND nc.enabled = 1
            """,
            (cid,),
        )
        links = await cur.fetchall()
        v_cur = await conn.execute("SELECT * FROM vulnerabilities WHERE cve_id = ?", (cid,))
        vuln_row = await v_cur.fetchone()

    if not links:
        return []

    cvss_text = (
        f"{vuln_row['cvss_score']:.1f} ({vuln_row['severity']})"
        if (vuln_row and vuln_row["cvss_score"] is not None)
        else (vuln_row["severity"] if vuln_row else "UNKNOWN")
    )
    epss_text = (
        f"{vuln_row['epss_score'] * 100:.1f}%"
        if (vuln_row and vuln_row["epss_score"] is not None)
        else "N/A"
    )
    note_ctx = {
        "cve_id": cid,
        "severity": (vuln_row["severity"] if vuln_row else "UNKNOWN") or "UNKNOWN",
        "vendor": (vuln_row["vendor"] if vuln_row else "Vendor") or "Vendor",
        "product": (vuln_row["product"] if vuln_row else "") or "",
        "title": (vuln_row["title"] if vuln_row else "") or "",
        "description": (vuln_row["description"] if vuln_row else "") or "",
        "cvss": cvss_text,
        "epss": epss_text,
        "is_kev": "YES" if (vuln_row and bool(vuln_row["is_kev"])) else "No",
        "kev_due_date": (vuln_row["kev_due_date"] if vuln_row else None) or "N/A",
        "kev_required_action": (vuln_row["kev_required_action"] if vuln_row else None) or "Review vendor advisory and patch.",
        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cid}",
        "reason": reason.strip() if reason else "",
        "actor": actor.strip() if actor and actor.strip() else "VulnPulse",
    }

    results: list[dict[str, Any]] = []
    for row in links:
        channel_id = int(row["channel_id"])
        channel_name = row["channel_name"]
        ticket_id = int(row["ticket_id"])
        config = decrypt_channel_config(db.secret_box, "connectwise", row["config_json"])

        if not _is_two_way_enabled(config):
            results.append(
                {
                    "channel_id": channel_id,
                    "ticket_id": ticket_id,
                    "status": "skipped",
                    "detail": "Two-way sync is disabled on this channel.",
                }
            )
            continue

        if bool(row["remote_closed"]):
            results.append(
                {
                    "channel_id": channel_id,
                    "ticket_id": ticket_id,
                    "status": "skipped",
                    "detail": f"Ticket #{ticket_id} is already closed in ConnectWise.",
                }
            )
            continue

        if status_norm == "ignored" and not _bool_cfg(config, "close_on_ignored", True):
            results.append(
                {
                    "channel_id": channel_id,
                    "ticket_id": ticket_id,
                    "status": "skipped",
                    "detail": "Closing ConnectWise tickets on Ignored status is disabled on this channel.",
                }
            )
            continue

        target_status = ""
        note_tmpl = ""
        if status_norm == "resolved":
            target_status = (config.get("closed_status_name") or "").strip()
            note_tmpl = (config.get("resolved_note_template") or "").strip() or DEFAULT_RESOLVED_NOTE_TEMPLATE
        elif status_norm == "ignored":
            target_status = (config.get("closed_status_name") or "").strip()
            note_tmpl = (config.get("ignored_note_template") or "").strip() or DEFAULT_IGNORED_NOTE_TEMPLATE
        elif status_norm == "acknowledged":
            target_status = (config.get("acknowledged_status_name") or "").strip()
            note_tmpl = (config.get("acknowledged_note_template") or "").strip() or DEFAULT_ACKNOWLEDGED_NOTE_TEMPLATE

        note_text = ""
        if _bool_cfg(config, "post_internal_notes", True) and note_tmpl:
            rendered = render_cw_template(note_tmpl, note_ctx).strip()
            if reason and reason.strip() and "{reason}" not in note_tmpl:
                rendered = f"{rendered}\nReason: {reason.strip()}"
            is_default_tmpl = note_tmpl in (
                DEFAULT_RESOLVED_NOTE_TEMPLATE,
                DEFAULT_IGNORED_NOTE_TEMPLATE,
                DEFAULT_ACKNOWLEDGED_NOTE_TEMPLATE,
            )
            if actor and actor.strip() and is_default_tmpl and "{actor}" not in note_tmpl:
                rendered = f"{rendered}\nActioned by: {actor.strip()}"
            note_text = rendered

        if not target_status:
            results.append(
                {
                    "channel_id": channel_id,
                    "ticket_id": ticket_id,
                    "status": "skipped",
                    "detail": f"No ConnectWise status configured for VulnPulse status '{status_norm}'.",
                }
            )
            continue

        ok, detail, remote_status, remote_closed = await _cw_notifier.update_ticket_status(
            client,
            config,
            ticket_id,
            target_status,
            note_text=note_text,
        )
        safe_detail = redact_secrets(detail)
        now = utc_now_iso()

        async with db.connect() as conn:
            if ok:
                await conn.execute(
                    """
                    UPDATE psa_ticket_links
                    SET remote_status = ?, remote_closed = ?, last_synced_at = ?
                    WHERE id = ?
                    """,
                    (remote_status, 1 if remote_closed else 0, now, row["link_id"]),
                )
            await conn.execute(
                """
                INSERT INTO alert_history (cve_id, stage, channel_id, channel_name, channel_type, status, detail, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cid,
                    "psa_sync",
                    channel_id,
                    channel_name,
                    "connectwise",
                    "sent" if ok else "failed",
                    safe_detail,
                    now,
                ),
            )
            await conn.commit()

        if not ok:
            logger.warning("ConnectWise outbound sync failed for %s ticket #%s: %s", cid, ticket_id, safe_detail)

        results.append(
            {
                "channel_id": channel_id,
                "ticket_id": ticket_id,
                "status": "sent" if ok else "failed",
                "detail": safe_detail,
                "remote_status": remote_status,
                "remote_closed": remote_closed,
            }
        )

    return results


async def sync_psa_tickets_to_vulnpulse(
    db: Database,
    client: httpx.AsyncClient,
    *,
    cve_id: str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Poll linked ConnectWise tickets and mark resolved VulnPulse CVEs when closed in PSA.

    Never reopens CVEs already marked resolved or ignored in VulnPulse.
    """
    clauses = ["nc.channel_type = 'connectwise'", "nc.enabled = 1"]
    params: list[Any] = []
    if cve_id:
        clauses.append("p.cve_id = ?")
        params.append(cve_id.strip().upper())
    else:
        clauses.append("p.remote_closed = 0")

    where_sql = " AND ".join(clauses)
    async with db.connect() as conn:
        cur = await conn.execute(
            f"""
            SELECT p.id AS link_id, p.cve_id, p.channel_id, p.ticket_id,
                   nc.name AS channel_name, nc.config_json,
                   v.status AS vuln_status
            FROM psa_ticket_links p
            JOIN notification_channels nc ON nc.id = p.channel_id
            JOIN vulnerabilities v ON v.cve_id = p.cve_id
            WHERE {where_sql}
            """,
            params,
        )
        rows = await cur.fetchall()

    if not rows:
        return {"status": "ok", "checked": 0, "updated_links": 0, "resolved_cves": 0, "errors": []}

    by_channel: dict[int, list[Any]] = {}
    for row in rows:
        by_channel.setdefault(int(row["channel_id"]), []).append(row)

    checked = 0
    updated_links = 0
    resolved_cves = 0
    errors: list[str] = []

    for channel_id, channel_rows in by_channel.items():
        first = channel_rows[0]
        channel_name = first["channel_name"]
        config = decrypt_channel_config(db.secret_box, "connectwise", first["config_json"])
        if not _is_two_way_enabled(config):
            continue

        ticket_ids = [int(r["ticket_id"]) for r in channel_rows]
        try:
            tickets_map = await _cw_notifier.fetch_tickets_batch(client, config, ticket_ids)
        except Exception as exc:
            err = redact_secrets(f"Channel '{channel_name}' sync failed: {exc}")
            logger.warning(err)
            errors.append(err)
            continue

        now = utc_now_iso()
        async with db.connect() as conn:
            for row in channel_rows:
                tid = int(row["ticket_id"])
                remote = tickets_map.get(tid)
                if not remote:
                    continue
                checked += 1
                remote_closed = bool(remote.get("closed", False))
                remote_status = str(remote.get("status", ""))
                await conn.execute(
                    """
                    UPDATE psa_ticket_links
                    SET remote_status = ?, remote_closed = ?, last_synced_at = ?
                    WHERE id = ?
                    """,
                    (remote_status, 1 if remote_closed else 0, now, row["link_id"]),
                )
                updated_links += 1

                # Only auto-resolve open/acknowledged CVEs when ALL linked CW tickets are closed; never reopen.
                if remote_closed:
                    rem_cur = await conn.execute(
                        "SELECT COUNT(*) FROM psa_ticket_links WHERE cve_id = ? AND remote_closed = 0",
                        (row["cve_id"],),
                    )
                    remaining_open = int((await rem_cur.fetchone())[0] or 0)
                    st_cur = await conn.execute(
                        "SELECT status FROM vulnerabilities WHERE cve_id = ?",
                        (row["cve_id"],),
                    )
                    st_row = await st_cur.fetchone()
                    live_status = str(st_row["status"]) if st_row else ""
                    if remaining_open == 0 and live_status in ("open", "acknowledged"):
                        await conn.execute(
                            "UPDATE vulnerabilities SET status = 'resolved', updated_at = ? WHERE cve_id = ?",
                            (now, row["cve_id"]),
                        )
                        resolved_cves += 1
                        await conn.execute(
                            """
                            INSERT INTO alert_history (cve_id, stage, channel_id, channel_name, channel_type, status, detail, created_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                row["cve_id"],
                                "psa_sync",
                                channel_id,
                                channel_name,
                                "connectwise",
                                "sent",
                                f"Synced closure from ConnectWise ticket #{tid}; marked {row['cve_id']} resolved.",
                                now,
                            ),
                        )
            await conn.commit()

    return {
        "status": "ok" if not errors else "partial",
        "checked": checked,
        "updated_links": updated_links,
        "resolved_cves": resolved_cves,
        "errors": errors,
    }


async def create_manual_psa_ticket(
    db: Database,
    client: httpx.AsyncClient,
    cve_id: str,
    channel_id: int | None = None,
    overrides: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Manually trigger ConnectWise ticket creation/linking for a specific CVE."""
    cid = cve_id.strip().upper()
    async with db.connect() as conn:
        v_cur = await conn.execute("SELECT * FROM vulnerabilities WHERE cve_id = ?", (cid,))
        vuln = await v_cur.fetchone()
        if not vuln:
            raise LookupError(f"Vulnerability {cid} not found.")

        if channel_id is not None:
            c_cur = await conn.execute(
                "SELECT * FROM notification_channels WHERE id = ? AND channel_type = 'connectwise' AND enabled = 1",
                (int(channel_id),),
            )
        else:
            c_cur = await conn.execute(
                "SELECT * FROM notification_channels WHERE channel_type = 'connectwise' AND enabled = 1 ORDER BY id ASC"
            )
        channels = await c_cur.fetchall()

    if not channels:
        raise ValueError("No enabled ConnectWise PSA channels configured.")

    public_url = await db.get_setting("public_url", "http://localhost:8080")
    matched = [
        (r.get("name") or r.get("rule_name") or "").strip()
        for r in parse_json_list(vuln["matched_rules_json"])
        if isinstance(r, dict) and (r.get("name") or r.get("rule_name"))
    ]
    payload = AlertPayload(
        cve_id=vuln["cve_id"],
        title=vuln["title"],
        description=vuln["description"],
        vendor=vuln["vendor"],
        product=vuln["product"],
        cvss_score=vuln["cvss_score"],
        severity=vuln["severity"],
        epss_score=vuln["epss_score"],
        epss_percentile=vuln["epss_percentile"],
        is_kev=bool(vuln["is_kev"]),
        kev_due_date=vuln["kev_due_date"],
        kev_required_action=vuln["kev_required_action"],
        kev_known_ransomware=vuln["kev_known_ransomware"] or "",
        stage="kev_upgraded" if bool(vuln["is_kev"]) else "discovered",
        matched_rules=matched,
        references=parse_json_list(vuln["references_json"]),
        public_url=public_url,
        published_at=vuln["published_at"],
    )

    outcomes: list[dict[str, Any]] = []
    for ch in channels:
        ch_id = int(ch["id"])
        config = decrypt_channel_config(db.secret_box, "connectwise", ch["config_json"])
        eff_config = dict(config)
        if overrides:
            for key in ("type_name", "subtype_name", "item_name", "priority_name", "company_identifier"):
                if key in overrides and overrides[key] is not None and str(overrides[key]).strip():
                    eff_config[key] = str(overrides[key]).strip()
            if "initial_internal_note" in overrides and overrides["initial_internal_note"] is not None:
                eff_config["initial_internal_note_template"] = str(overrides["initial_internal_note"]).strip()
        eff_comp_id = (eff_config.get("company_identifier") or "").strip()
        eff_comp_name = str((overrides or {}).get("company_name") or "").strip()
        result = await _cw_notifier.send_alert(client, eff_config, payload)
        safe_detail = redact_secrets(result.detail)

        if result.external_id:
            await upsert_ticket_link(
                db,
                cid,
                ch_id,
                int(result.external_id),
                company_identifier=eff_comp_id,
                company_name=eff_comp_name,
                ticket_url=result.external_url,
                remote_status=result.external_status,
                remote_closed=False,
            )

        now = utc_now_iso()
        async with db.connect() as conn:
            await conn.execute(
                """
                INSERT INTO alert_history (cve_id, stage, channel_id, channel_name, channel_type, status, detail, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cid,
                    "manual_ticket",
                    ch_id,
                    ch["name"],
                    "connectwise",
                    result.status,
                    safe_detail,
                    now,
                ),
            )
            await conn.commit()

        outcomes.append(
            {
                "channel_id": ch_id,
                "channel_name": ch["name"],
                "company_identifier": eff_comp_id,
                "company_name": eff_comp_name,
                "ok": result.ok,
                "status": result.status,
                "detail": safe_detail,
                "ticket_id": result.external_id,
                "ticket_url": result.external_url,
                "remote_status": result.external_status,
            }
        )

    return outcomes


def build_ninjaone_company_note(
    cve_id: str,
    org_name: str,
    affected_count: int,
    total_devices: int,
    matched_software: list[str] | None = None,
    *,
    is_internal: bool = False,
    ninjaone_base_url: str = "",
) -> str:
    """Concise company-level NinjaOne exposure note (intentionally omits per-device details)."""
    sw_hint = ", ".join((matched_software or [])[:3])
    internal_tag = " [INTERNAL]" if is_internal else ""
    lines = [
        f"[VulnPulse × NinjaOne]{internal_tag} {org_name}: ~{affected_count} of {total_devices} managed device(s) appear affected by {cve_id}.",
    ]
    if sw_hint:
        lines.append(f"Matched Inventory: {sw_hint}")
    if ninjaone_base_url:
        lines.append(f"Next Step: Open NinjaOne ({ninjaone_base_url}) to identify exact endpoints in {org_name} and remediate.")
    else:
        lines.append(f"Next Step: Open NinjaOne to identify exact endpoints in {org_name} and remediate.")
    return "\n".join(lines)


async def create_company_psa_tickets_for_cve(
    db: Database,
    client: httpx.AsyncClient,
    cve_id: str,
    *,
    channel_id: int | None = None,
    target_org_ids: list[int] | None = None,
    overrides: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Create/deduplicate ConnectWise tickets per NinjaOne-affected company."""
    cid = cve_id.strip().upper()
    async with db.connect() as conn:
        v_cur = await conn.execute("SELECT * FROM vulnerabilities WHERE cve_id = ?", (cid,))
        vuln_row = await v_cur.fetchone()
        if not vuln_row:
            raise LookupError(f"Vulnerability {cid} not found.")
        if channel_id is not None:
            c_cur = await conn.execute(
                "SELECT * FROM notification_channels WHERE id = ? AND channel_type = 'connectwise' AND enabled = 1",
                (int(channel_id),),
            )
        else:
            c_cur = await conn.execute(
                "SELECT * FROM notification_channels WHERE channel_type = 'connectwise' AND enabled = 1 ORDER BY id ASC LIMIT 1"
            )
        ch = await c_cur.fetchone()

    if not ch:
        raise ValueError("No enabled ConnectWise PSA channel found.")

    vuln = dict(vuln_row)
    ch_id = int(ch["id"])
    base_cfg = decrypt_channel_config(db.secret_box, "connectwise", ch["config_json"])
    default_internal_cw = (base_cfg.get("company_identifier") or "").strip()
    ninja_base = (await db.get_setting("ninjaone_base_url", "https://app.ninjarmm.com")).strip()
    fallback_internal = (await db.get_setting("ninjaone_fallback_to_internal", "true")).lower() == "true"
    try:
        max_tickets = max(1, min(50, int(await db.get_setting("ninjaone_max_company_tickets_per_cve", "10") or 10)))
    except ValueError:
        max_tickets = 10

    affected_orgs = await match_cve_to_ninjaone_orgs(db, vuln)
    if target_org_ids is not None:
        wanted = {int(oid) for oid in target_org_ids}
        affected_orgs = [o for o in affected_orgs if o["org_id"] in wanted]

    outcomes: list[dict[str, Any]] = []
    if not affected_orgs:
        if fallback_internal and target_org_ids is None:
            return await create_manual_psa_ticket(db, client, cid, channel_id=ch_id, overrides=overrides)
        return outcomes

    created_or_attempted = 0
    for org in affected_orgs:
        comp_id = (org.get("cw_company_identifier") or "").strip()
        if not comp_id and org.get("is_internal"):
            comp_id = default_internal_cw

        if not comp_id:
            outcomes.append(
                {
                    "org_id": org["org_id"],
                    "company_name": org["org_name"],
                    "company_identifier": "",
                    "ok": True,
                    "status": "skipped",
                    "detail": f"Skipped '{org['org_name']}': no ConnectWise Company Identifier mapped.",
                }
            )
            continue

        if created_or_attempted >= max_tickets:
            outcomes.append(
                {
                    "org_id": org["org_id"],
                    "company_name": org["org_name"],
                    "company_identifier": comp_id,
                    "ok": True,
                    "status": "skipped",
                    "detail": f"Skipped '{org['org_name']}': per-CVE company ticket cap ({max_tickets}) reached.",
                }
            )
            continue

        note = build_ninjaone_company_note(
            cid,
            org["org_name"],
            int(org["affected_device_count"]),
            int(org["total_devices"]),
            org.get("matched_software") or [],
            is_internal=bool(org.get("is_internal")),
            ninjaone_base_url=ninja_base,
        )
        existing_init = (base_cfg.get("initial_internal_note_template") or "").strip()
        combined_note = f"{note}\n\n{existing_init}" if existing_init else note
        merged_overrides = {
            **(overrides or {}),
            "company_identifier": comp_id,
            "company_name": org["org_name"],
            "initial_internal_note": combined_note,
        }
        res_list = await create_manual_psa_ticket(db, client, cid, channel_id=ch_id, overrides=merged_overrides)
        created_or_attempted += 1
        for item in res_list:
            item["org_id"] = org["org_id"]
            item["affected_device_count"] = org["affected_device_count"]
            outcomes.append(item)

    return outcomes


async def link_existing_psa_ticket(
    db: Database,
    client: httpx.AsyncClient,
    cve_id: str,
    ticket_id: int,
    channel_id: int | None = None,
) -> dict[str, Any]:
    """Verify and link an existing ConnectWise ticket ID to a vulnerability."""
    cid = cve_id.strip().upper()
    async with db.connect() as conn:
        v_cur = await conn.execute("SELECT cve_id, status FROM vulnerabilities WHERE cve_id = ?", (cid,))
        vuln = await v_cur.fetchone()
        if not vuln:
            raise LookupError(f"Vulnerability {cid} not found.")

        if channel_id is not None:
            c_cur = await conn.execute(
                "SELECT * FROM notification_channels WHERE id = ? AND channel_type = 'connectwise' AND enabled = 1",
                (int(channel_id),),
            )
        else:
            c_cur = await conn.execute(
                "SELECT * FROM notification_channels WHERE channel_type = 'connectwise' AND enabled = 1 ORDER BY id ASC"
            )
        ch = await c_cur.fetchone()

    if not ch:
        raise ValueError("No enabled ConnectWise PSA channel found.")

    ch_id = int(ch["id"])
    config = decrypt_channel_config(db.secret_box, "connectwise", ch["config_json"])
    tickets_map = await _cw_notifier.fetch_tickets_batch(client, config, [int(ticket_id)])
    remote = tickets_map.get(int(ticket_id))
    if not remote:
        raise ValueError(f"ConnectWise ticket #{ticket_id} was not found.")

    remote_status = str(remote.get("status", ""))
    remote_closed = bool(remote.get("closed", False))
    ticket_url = _build_ticket_web_url(config.get("site_url", ""), int(ticket_id))

    comp_ident = str(config.get("company_identifier") or "").strip()
    await upsert_ticket_link(
        db,
        cid,
        ch_id,
        int(ticket_id),
        company_identifier=comp_ident,
        ticket_url=ticket_url,
        remote_status=remote_status,
        remote_closed=remote_closed,
    )

    now = utc_now_iso()
    async with db.connect() as conn:
        if remote_closed and vuln["status"] in ("open", "acknowledged"):
            rem_cur = await conn.execute(
                "SELECT COUNT(*) FROM psa_ticket_links WHERE cve_id = ? AND remote_closed = 0",
                (cid,),
            )
            if int((await rem_cur.fetchone())[0] or 0) == 0:
                await conn.execute(
                    "UPDATE vulnerabilities SET status = 'resolved', updated_at = ? WHERE cve_id = ?",
                    (now, cid),
                )
        await conn.execute(
            """
            INSERT INTO alert_history (cve_id, stage, channel_id, channel_name, channel_type, status, detail, created_at)
            VALUES (?, 'psa_link', ?, ?, 'connectwise', 'sent', ?, ?)
            """,
            (cid, ch_id, ch["name"], f"Linked existing ConnectWise ticket #{ticket_id} ({remote_status or 'Open'}).", now),
        )
        await conn.commit()

    return {
        "cve_id": cid,
        "channel_id": ch_id,
        "channel_name": ch["name"],
        "ticket_id": int(ticket_id),
        "ticket_url": ticket_url,
        "remote_status": remote_status,
        "remote_closed": remote_closed,
    }


async def unlink_psa_ticket(
    db: Database,
    cve_id: str,
    channel_id: int,
    ticket_id: int,
) -> bool:
    """Remove a PSA ticket link from VulnPulse without modifying ConnectWise."""
    cid = cve_id.strip().upper()
    async with db.connect() as conn:
        cur = await conn.execute(
            "DELETE FROM psa_ticket_links WHERE cve_id = ? AND channel_id = ? AND ticket_id = ?",
            (cid, int(channel_id), int(ticket_id)),
        )
        await conn.commit()
        return cur.rowcount > 0


def _feed_category_allowed(category: str, scope: str) -> bool:
    cat = (category or "").strip().lower()
    if scope == "all_feeds":
        return True
    if scope == "vendor_blogs":
        return cat == "vendor blog"
    return cat in {"vendor blog", "vendor", "government", "advisory"}


async def append_blog_mentions_to_open_psa_tickets(
    db: Database,
    client: httpx.AsyncClient,
    new_items: list[dict[str, Any]],
    max_notes_per_poll: int = 10,
) -> dict[str, int]:
    """Post new blog/advisory mentions as batched Internal Analysis notes on open ConnectWise tickets."""
    stats = {"posted": 0, "skipped": 0, "failed": 0}
    if not new_items:
        return stats

    all_cves = sorted(
        {
            str(cid).strip().upper()
            for it in new_items
            for cid in (it.get("cve_ids") or [])
            if str(cid).strip()
        }
    )
    if not all_cves:
        return stats

    placeholders = ",".join("?" for _ in all_cves)
    async with db.connect() as conn:
        cur = await conn.execute(
            f"""
            SELECT l.id AS link_id, l.cve_id, l.channel_id, l.ticket_id,
                   nc.name AS channel_name, nc.config_json
            FROM psa_ticket_links l
            JOIN notification_channels nc ON nc.id = l.channel_id
            JOIN vulnerabilities v ON v.cve_id = l.cve_id
            WHERE l.cve_id IN ({placeholders})
              AND l.remote_closed = 0
              AND nc.enabled = 1
              AND nc.channel_type = 'connectwise'
              AND v.status NOT IN ('resolved', 'ignored')
            ORDER BY l.id ASC
            """,
            all_cves,
        )
        open_links = [dict(r) for r in await cur.fetchall()]

    if not open_links:
        return stats

    for link in open_links:
        cid = str(link["cve_id"]).strip().upper()
        link_id = int(link["link_id"])
        channel_id = int(link["channel_id"])
        ticket_id = int(link["ticket_id"])
        config = decrypt_channel_config(db.secret_box, "connectwise", link["config_json"])

        if not _bool_cfg(config, "append_blog_mentions", False):
            stats["skipped"] += 1
            continue

        scope = str(config.get("blog_mention_scope") or "blogs_and_advisories").strip().lower()
        matching_items = [
            it
            for it in new_items
            if it.get("id")
            and cid in {str(c).strip().upper() for c in (it.get("cve_ids") or [])}
            and _feed_category_allowed(str(it.get("feed_category") or ""), scope)
        ]
        if not matching_items:
            continue

        async with db.connect() as conn:
            posted_cur = await conn.execute(
                "SELECT rss_item_id FROM psa_ticket_blog_notes WHERE ticket_link_id = ?",
                (link_id,),
            )
            already_posted = {int(r["rss_item_id"]) for r in await posted_cur.fetchall()}

        pending = [it for it in matching_items if int(it["id"]) not in already_posted]
        if not pending:
            continue

        if stats["posted"] >= max_notes_per_poll:
            stats["skipped"] += 1
            continue

        tmpl = (config.get("blog_mention_note_template") or "").strip() or DEFAULT_BLOG_MENTION_NOTE_TEMPLATE
        blocks: list[str] = []
        for it in pending:
            summary_raw = str(it.get("summary") or "").strip()
            summary_trimmed = f"{summary_raw[:397]}..." if len(summary_raw) > 400 else summary_raw
            ctx = {
                "cve_id": cid,
                "feed_name": str(it.get("feed_name") or "Security Feed").strip(),
                "feed_category": str(it.get("feed_category") or "Advisory").strip(),
                "article_title": str(it.get("title") or "").strip(),
                "article_url": safe_link(str(it.get("link") or "")) or "",
                "article_summary": summary_trimmed or "No summary provided.",
            }
            rendered = render_cw_template(tmpl, ctx).strip()
            if rendered:
                blocks.append(rendered)

        if not blocks:
            continue

        note_body = "\n\n---\n\n".join(blocks)
        ok, detail = await _cw_notifier.post_internal_note(client, config, ticket_id, note_body)
        safe_detail = redact_secrets(detail)
        now = utc_now_iso()

        async with db.connect() as conn:
            if ok:
                for it in pending:
                    await conn.execute(
                        """
                        INSERT OR IGNORE INTO psa_ticket_blog_notes (ticket_link_id, rss_item_id, posted_at)
                        VALUES (?, ?, ?)
                        """,
                        (link_id, int(it["id"]), now),
                    )
            await conn.execute(
                """
                INSERT INTO alert_history (cve_id, stage, channel_id, channel_name, channel_type, status, detail, created_at)
                VALUES (?, 'psa_blog_note', ?, ?, 'connectwise', ?, ?, ?)
                """,
                (
                    cid,
                    channel_id,
                    link["channel_name"],
                    "sent" if ok else "failed",
                    f"{safe_detail} ({len(pending)} article(s))",
                    now,
                ),
            )
            await conn.commit()

        if ok:
            stats["posted"] += 1
        else:
            stats["failed"] += 1
            logger.warning("ConnectWise blog note post failed for %s ticket #%s: %s", cid, ticket_id, safe_detail)

    return stats
