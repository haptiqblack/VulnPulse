"""Alert routing, deduplication enforcement, and notification dispatch."""

from __future__ import annotations

import json
import logging
from typing import Any

import httpx

from app.database import Database, parse_json_dict, parse_json_list, utc_now_iso
from app.models import AlertPayload, ArticlePayload, NotifyResult
from app.notifiers import decrypt_channel_config, get_notifier
from app.notifiers.email_smtp import SmtpEmailNotifier
from app.services.matcher import determine_alert_stage, record_alert_state
from app.services.ninjaone import match_cve_to_ninjaone_orgs
from app.services.psa_sync import build_ninjaone_company_note, upsert_ticket_link
from app.utils.redact import redact_secrets

logger = logging.getLogger("vulnpulse.dispatcher")


def _vuln_row_to_payload(
    row: dict[str, Any],
    stage: str,
    rule_names: list[str],
    public_url: str,
) -> AlertPayload:
    return AlertPayload(
        cve_id=row["cve_id"],
        title=row.get("title") or row["cve_id"],
        description=row.get("description") or "",
        vendor=row.get("vendor") or "",
        product=row.get("product") or "",
        cvss_score=row.get("cvss_score"),
        severity=row.get("severity") or "UNKNOWN",
        epss_score=row.get("epss_score"),
        epss_percentile=row.get("epss_percentile"),
        is_kev=bool(row.get("is_kev")),
        kev_due_date=row.get("kev_due_date"),
        kev_required_action=row.get("kev_required_action") or "",
        kev_known_ransomware=row.get("kev_known_ransomware") or "",
        stage=stage,
        matched_rules=rule_names,
        references=parse_json_list(row.get("references_json")),
        public_url=public_url,
        published_at=row.get("published_at"),
    )


def _select_target_channels(
    matched_rules: list[dict[str, Any]],
    enabled_channels: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    explicit_ids: set[int] = set()
    broadcast_all = False

    for rule in matched_rules:
        cids = rule.get("channel_ids") or []
        if not cids:
            broadcast_all = True
        else:
            for cid in cids:
                try:
                    explicit_ids.add(int(cid))
                except (TypeError, ValueError):
                    pass

    if broadcast_all:
        # Broadcast-all rules notify chat/email/webhook channels, but PSA ticket creation
        # remains strictly opt-in unless ConnectWise was explicitly routed on a rule.
        return [
            ch
            for ch in enabled_channels
            if ch["channel_type"] != "connectwise" or ch["id"] in explicit_ids
        ]
    return [ch for ch in enabled_channels if ch["id"] in explicit_ids]


async def dispatch_alerts_for_cves(
    db: Database,
    client: httpx.AsyncClient,
    matches: dict[str, list[dict[str, Any]]],
) -> dict[str, int]:
    """Dispatch notifications for matched CVEs respecting stage deduplication."""
    stats = {"evaluated": len(matches), "sent": 0, "skipped": 0, "failed": 0}
    if not matches:
        return stats

    public_url = await db.get_setting("public_url", "http://localhost:8080")
    digest_global = (await db.get_setting("smtp_digest_enabled", "false")).lower() == "true"
    ninja_enabled = (await db.get_setting("ninjaone_enabled", "false")).lower() == "true"
    ninja_per_company = (await db.get_setting("ninjaone_per_company_tickets", "false")).lower() == "true"
    fallback_internal = (await db.get_setting("ninjaone_fallback_to_internal", "true")).lower() == "true"
    ninja_base = (await db.get_setting("ninjaone_base_url", "https://app.ninjarmm.com")).strip()
    try:
        max_comp = max(1, min(50, int(await db.get_setting("ninjaone_max_company_tickets_per_cve", "10") or 10)))
    except ValueError:
        max_comp = 10

    async with db.connect() as conn:
        ch_cursor = await conn.execute(
            "SELECT * FROM notification_channels WHERE enabled = 1 ORDER BY id ASC"
        )
        enabled_channels = [dict(r) for r in await ch_cursor.fetchall()]

    if not enabled_channels:
        return stats

    vuln_by_id: dict[str, dict[str, Any]] = {}
    match_keys = list(matches.keys())
    async with db.connect() as conn:
        for i in range(0, len(match_keys), 500):
            chunk = match_keys[i : i + 500]
            placeholders = ",".join("?" for _ in chunk)
            v_cursor = await conn.execute(
                f"SELECT * FROM vulnerabilities WHERE cve_id IN ({placeholders})",
                chunk,
            )
            for v_row in await v_cursor.fetchall():
                vuln_by_id[v_row["cve_id"]] = dict(v_row)

    cw_created_counts: dict[int, int] = {}

    for cve_id, matched_rules in matches.items():
        vuln = vuln_by_id.get(cve_id)
        if not vuln:
            continue

        stage = await determine_alert_stage(db, cve_id, bool(vuln["is_kev"]))
        if not stage:
            stats["skipped"] += 1
            continue

        target_channels = _select_target_channels(matched_rules, enabled_channels)
        if not target_channels:
            continue

        rule_names = [r["name"] for r in matched_rules]
        payload = _vuln_row_to_payload(vuln, stage, rule_names, public_url)
        now = utc_now_iso()
        any_delivered = False
        history_rows: list[tuple[Any, ...]] = []

        for ch in target_channels:
            ch_type = ch["channel_type"]
            notifier = get_notifier(ch_type)
            config = (
                decrypt_channel_config(db.secret_box, ch_type, ch.get("config_json"))
                if db.secret_box
                else parse_json_dict(ch.get("config_json"))
            )
            if not notifier:
                continue

            cap_skipped = False
            if ch_type == "connectwise":
                auto_mode = str(config.get("auto_create_mode") or "manual").strip().lower()
                try:
                    max_per_poll = max(1, min(50, int(config.get("max_tickets_per_poll", 5))))
                except (TypeError, ValueError):
                    max_per_poll = 5

                if auto_mode == "manual":
                    stats["skipped"] += 1
                    continue
                if auto_mode == "kev_only" and not payload.is_kev:
                    stats["skipped"] += 1
                    continue
                if auto_mode == "kev_or_trending":
                    has_trending_rule = any(int(r.get("min_blog_sources") or 0) > 0 for r in matched_rules)
                    if not payload.is_kev and not has_trending_rule:
                        stats["skipped"] += 1
                        continue

                ch_id_int = int(ch["id"])

                if ninja_enabled and ninja_per_company:
                    affected_orgs = await match_cve_to_ninjaone_orgs(db, vuln)
                    default_cw_comp = (config.get("company_identifier") or "").strip()
                    company_targets: list[dict[str, str]] = []
                    for org in affected_orgs:
                        cid_str = (org.get("cw_company_identifier") or "").strip()
                        if not cid_str and org.get("is_internal"):
                            cid_str = default_cw_comp
                        if not cid_str:
                            continue
                        note_txt = build_ninjaone_company_note(
                            cve_id,
                            org["org_name"],
                            int(org["affected_device_count"]),
                            int(org["total_devices"]),
                            org.get("matched_software") or [],
                            is_internal=bool(org.get("is_internal")),
                            ninjaone_base_url=ninja_base,
                        )
                        company_targets.append({"id": cid_str, "name": org["org_name"], "note": note_txt})
                        if len(company_targets) >= max_comp:
                            break

                    if not company_targets and not affected_orgs and fallback_internal and default_cw_comp:
                        company_targets.append({"id": default_cw_comp, "name": "", "note": ""})

                    if not company_targets:
                        stats["skipped"] += 1
                        continue

                    for target in company_targets:
                        if cw_created_counts.get(ch_id_int, 0) >= max_per_poll:
                            res_t = NotifyResult(
                                ok=True,
                                status="skipped",
                                detail=f"ConnectWise per-poll safety cap ({max_per_poll}) reached; ticket for {target['name'] or target['id']} skipped.",
                            )
                            stats["skipped"] += 1
                        else:
                            eff_cfg = dict(config)
                            eff_cfg["company_identifier"] = target["id"]
                            if target["note"]:
                                prev_init = (eff_cfg.get("initial_internal_note_template") or "").strip()
                                eff_cfg["initial_internal_note_template"] = (
                                    f"{target['note']}\n\n{prev_init}" if prev_init else target["note"]
                                )
                            res_t = await notifier.send_alert(client, eff_cfg, payload)
                            if res_t.external_id:
                                await upsert_ticket_link(
                                    db,
                                    cve_id,
                                    ch_id_int,
                                    int(res_t.external_id),
                                    company_identifier=target["id"],
                                    company_name=target["name"],
                                    ticket_url=res_t.external_url,
                                    remote_status=res_t.external_status,
                                    remote_closed=False,
                                )
                            if res_t.status == "sent":
                                cw_created_counts[ch_id_int] = cw_created_counts.get(ch_id_int, 0) + 1
                                stats["sent"] += 1
                                any_delivered = True
                            elif res_t.status == "skipped":
                                stats["skipped"] += 1
                                any_delivered = True
                            else:
                                stats["failed"] += 1
                        history_rows.append(
                            (
                                cve_id,
                                stage,
                                ch["id"],
                                ch["name"],
                                ch_type,
                                json.dumps(rule_names),
                                res_t.status,
                                redact_secrets(res_t.detail),
                                now,
                            )
                        )
                    continue

                if cw_created_counts.get(ch_id_int, 0) >= max_per_poll:
                    cap_skipped = True
                    result = NotifyResult(
                        ok=True,
                        status="skipped",
                        detail=f"ConnectWise per-poll safety cap ({max_per_poll}) reached; ticket skipped.",
                    )
                else:
                    result = await notifier.send_alert(client, config, payload)
                    if result.status == "sent":
                        cw_created_counts[ch_id_int] = cw_created_counts.get(ch_id_int, 0) + 1
            elif ch_type == "smtp" and (config.get("mode") == "digest" or digest_global):
                result = NotifyResult(
                    ok=True,
                    status="pending_digest",
                    detail="Queued for next SMTP email digest.",
                )
            else:
                result = await notifier.send_alert(client, config, payload)

            safe_detail = redact_secrets(result.detail)
            if ch_type == "connectwise" and result.external_id:
                await upsert_ticket_link(
                    db,
                    cve_id,
                    int(ch["id"]),
                    int(result.external_id),
                    company_identifier=str(config.get("company_identifier") or "").strip(),
                    ticket_url=result.external_url,
                    remote_status=result.external_status,
                    remote_closed=False,
                )

            if result.status == "sent":
                stats["sent"] += 1
                any_delivered = True
            elif result.status == "pending_digest":
                any_delivered = True
            elif result.status == "skipped":
                stats["skipped"] += 1
                if not cap_skipped:
                    any_delivered = True
            else:
                stats["failed"] += 1
                logger.warning("Alert delivery failed on channel %s (%s): %s", ch["name"], cve_id, safe_detail)

            history_rows.append(
                (
                    cve_id,
                    stage,
                    ch["id"],
                    ch["name"],
                    ch_type,
                    json.dumps(rule_names),
                    result.status,
                    safe_detail,
                    now,
                )
            )

        if history_rows:
            async with db.connect() as conn:
                await conn.executemany(
                    """
                    INSERT INTO alert_history (
                        cve_id, stage, channel_id, channel_name, channel_type,
                        rule_names_json, status, detail, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    history_rows,
                )
                await conn.commit()

        if any_delivered:
            await record_alert_state(db, cve_id, stage, now)

    return stats


async def retry_alert_history_entry(
    db: Database,
    client: httpx.AsyncClient,
    alert_id: int,
) -> dict[str, Any]:
    """Retry a failed or skipped CVE alert history entry on its target channel."""
    async with db.connect() as conn:
        cur = await conn.execute("SELECT * FROM alert_history WHERE id = ?", (alert_id,))
        hist_row = await cur.fetchone()
    if not hist_row:
        raise LookupError(f"Alert #{alert_id} not found.")

    row = dict(hist_row)
    if row["status"] not in ("failed", "skipped"):
        raise ValueError("Only failed or skipped alerts can be retried.")
    if row.get("channel_id") is None:
        raise ValueError("Channel no longer exists for this alert.")
    if row.get("stage") in ("blog_post", "test"):
        raise ValueError("Only CVE vulnerability alerts can be retried.")

    async with db.connect() as conn:
        ch_cur = await conn.execute(
            "SELECT * FROM notification_channels WHERE id = ?",
            (int(row["channel_id"]),),
        )
        ch_row = await ch_cur.fetchone()
        v_cur = await conn.execute(
            "SELECT * FROM vulnerabilities WHERE cve_id = ?",
            (row["cve_id"],),
        )
        v_row = await v_cur.fetchone()

    if not ch_row:
        raise LookupError("Target notification channel no longer exists.")
    if not v_row:
        raise LookupError(f"Vulnerability {row['cve_id']} not found.")

    ch = dict(ch_row)
    vuln = dict(v_row)
    ch_type = ch["channel_type"]
    notifier = get_notifier(ch_type)
    if not notifier:
        raise LookupError(f"Unsupported channel type '{ch_type}'.")

    public_url = await db.get_setting("public_url", "http://localhost:8080")
    digest_global = (await db.get_setting("smtp_digest_enabled", "false")).lower() == "true"
    config = (
        decrypt_channel_config(db.secret_box, ch_type, ch.get("config_json"))
        if db.secret_box
        else parse_json_dict(ch.get("config_json"))
    )
    rule_names = parse_json_list(row.get("rule_names_json"))
    payload = _vuln_row_to_payload(vuln, row["stage"], rule_names, public_url)

    if ch_type == "smtp" and (config.get("mode") == "digest" or digest_global):
        result = NotifyResult(
            ok=True,
            status="pending_digest",
            detail="Queued for next SMTP email digest.",
        )
    else:
        result = await notifier.send_alert(client, config, payload)

    safe_detail = redact_secrets(result.detail)
    if ch_type == "connectwise" and result.external_id:
        await upsert_ticket_link(
            db,
            vuln["cve_id"],
            int(ch["id"]),
            int(result.external_id),
            company_identifier=str(config.get("company_identifier") or "").strip(),
            ticket_url=result.external_url,
            remote_status=result.external_status,
            remote_closed=False,
        )

    now = utc_now_iso()
    async with db.connect() as conn:
        await conn.execute(
            "UPDATE alert_history SET status = 'retried' WHERE id = ?",
            (alert_id,),
        )
        ins_cur = await conn.execute(
            """
            INSERT INTO alert_history (
                cve_id, stage, channel_id, channel_name, channel_type,
                rule_names_json, status, detail, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                vuln["cve_id"],
                row["stage"],
                ch["id"],
                ch["name"],
                ch_type,
                row.get("rule_names_json") or "[]",
                result.status,
                safe_detail,
                now,
            ),
        )
        new_id = int(ins_cur.lastrowid)
        await conn.commit()

    if result.status in ("sent", "pending_digest"):
        await record_alert_state(db, vuln["cve_id"], row["stage"], now)

    return {
        "ok": result.ok,
        "status": result.status,
        "detail": safe_detail,
        "alert_id": new_id,
        "original_alert_id": alert_id,
    }


async def flush_email_digests(db: Database) -> int:
    """Send all pending_digest alert_history rows grouped by SMTP channel."""
    public_url = await db.get_setting("public_url", "http://localhost:8080")
    async with db.connect() as conn:
        cursor = await conn.execute(
            """
            SELECT ah.id AS hist_id, ah.cve_id, ah.stage, ah.channel_id, ah.rule_names_json,
                   nc.config_json, nc.enabled, v.*
            FROM alert_history ah
            JOIN notification_channels nc ON nc.id = ah.channel_id
            JOIN vulnerabilities v ON v.cve_id = ah.cve_id
            WHERE ah.status = 'pending_digest' AND nc.channel_type = 'smtp' AND nc.enabled = 1
            ORDER BY ah.created_at ASC
            """
        )
        rows = [dict(r) for r in await cursor.fetchall()]

    if not rows:
        return 0

    grouped: dict[int, list[dict[str, Any]]] = {}
    for row in rows:
        grouped.setdefault(int(row["channel_id"]), []).append(row)

    notifier = SmtpEmailNotifier()
    flushed = 0

    for channel_id, items in grouped.items():
        config = (
            decrypt_channel_config(db.secret_box, "smtp", items[0].get("config_json"))
            if db.secret_box
            else parse_json_dict(items[0].get("config_json"))
        )
        payloads = [
            _vuln_row_to_payload(
                item,
                item["stage"],
                parse_json_list(item.get("rule_names_json")),
                public_url,
            )
            for item in items
        ]
        result = await notifier.send_batch(config, payloads)
        safe_detail = redact_secrets(result.detail)
        new_status = "sent" if result.ok else "failed"
        hist_ids = [int(item["hist_id"]) for item in items]
        placeholders = ",".join("?" for _ in hist_ids)
        async with db.connect() as conn:
            await conn.execute(
                f"UPDATE alert_history SET status = ?, detail = ? WHERE id IN ({placeholders})",
                [new_status, safe_detail, *hist_ids],
            )
            await conn.commit()
        if result.ok:
            flushed += len(items)

    return flushed


async def dispatch_article_alerts(
    db: Database,
    client: httpx.AsyncClient,
    feed: dict[str, Any],
    items: list[dict[str, Any]],
    is_test: bool = False,
) -> dict[str, int]:
    """Dispatch notifications for newly discovered blog/advisory articles."""
    stats = {"evaluated": len(items), "sent": 0, "skipped": 0, "failed": 0}
    if not items:
        return stats

    public_url = await db.get_setting("public_url", "http://localhost:8080")
    raw_cids = feed.get("notify_channel_ids_json")
    target_ids = parse_json_list(raw_cids) if isinstance(raw_cids, str) else list(raw_cids or [])

    async with db.connect() as conn:
        ch_cursor = await conn.execute(
            "SELECT * FROM notification_channels WHERE enabled = 1 ORDER BY id ASC"
        )
        enabled_channels = [dict(r) for r in await ch_cursor.fetchall()]

    if not enabled_channels:
        return stats

    if target_ids:
        wanted = {int(cid) for cid in target_ids}
        target_channels = [ch for ch in enabled_channels if ch["id"] in wanted]
    else:
        # Broadcast to chat/email/webhook channels; skip PSA ticket creation unless explicitly routed
        target_channels = [ch for ch in enabled_channels if ch["channel_type"] != "connectwise"]

    if not target_channels:
        return stats

    now = utc_now_iso()
    for item in items:
        cves = item.get("cve_ids")
        if isinstance(cves, str):
            cves = parse_json_list(cves)
        cves = list(cves or [])

        article = ArticlePayload(
            feed_name=feed["name"],
            feed_category=feed.get("category") or "Vendor Blog",
            title=item["title"],
            link=item.get("link") or "",
            summary=item.get("summary") or "",
            published_at=item.get("published_at"),
            cve_ids=cves,
            public_url=public_url,
            is_test=is_test,
        )
        ref_id = cves[0] if cves else f"BLOG:{feed['name'][:28]}"
        stage = "test" if is_test else "blog_post"
        any_sent = False

        for ch in target_channels:
            notifier = get_notifier(ch["channel_type"])
            if not notifier:
                continue
            config = (
                decrypt_channel_config(db.secret_box, ch["channel_type"], ch.get("config_json"))
                if db.secret_box
                else parse_json_dict(ch.get("config_json"))
            )
            result = await notifier.send_article(client, config, article)
            safe_detail = redact_secrets(result.detail)

            if result.status == "sent":
                stats["sent"] += 1
                any_sent = True
            elif result.status == "skipped":
                stats["skipped"] += 1
            else:
                stats["failed"] += 1

            async with db.connect() as conn:
                await conn.execute(
                    """
                    INSERT INTO alert_history (
                        cve_id, stage, channel_id, channel_name, channel_type,
                        rule_names_json, status, detail, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ref_id,
                        stage,
                        ch["id"],
                        ch["name"],
                        ch["channel_type"],
                        json.dumps([feed["name"]]),
                        result.status,
                        safe_detail,
                        now,
                    ),
                )
                await conn.commit()

        if any_sent and not is_test and item.get("id"):
            async with db.connect() as conn:
                await conn.execute(
                    "UPDATE rss_items SET notified_at = ? WHERE id = ?",
                    (now, item["id"]),
                )
                await conn.commit()

    return stats
