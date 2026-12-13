"""Watchlist rule evaluation and stage-aware alert deduplication."""

from __future__ import annotations

import json
from typing import Any

from app.database import Database, parse_json_list
from app.services.blog_mentions import get_cve_blog_source_counts


def _tokenize_keywords(raw: str) -> list[str]:
    return [tok.strip().lower() for tok in (raw or "").split(",") if tok.strip()]


def evaluate_rule(vuln: dict[str, Any], rule: dict[str, Any], blog_source_count: int = 0) -> bool:
    """Return True when a vulnerability satisfies all criteria of an enabled rule."""
    if not rule.get("enabled", True):
        return False

    min_blog_sources = int(rule.get("min_blog_sources") or 0)
    if min_blog_sources > 0 and blog_source_count < min_blog_sources:
        return False

    is_kev = bool(vuln.get("is_kev"))
    if rule.get("kev_only") and not is_kev:
        return False

    min_cvss = float(rule.get("min_cvss") or 0.0)
    cvss = vuln.get("cvss_score")
    if min_cvss > 0.0:
        if cvss is None:
            # Allow CISA KEVs without a CVSS score yet when min_cvss > 0 only if kev_only?
            # Strict check: if min_cvss > 0 and no CVSS score is available, allow KEVs if min_cvss <= 7.0
            # or wait until CVSS is known; better: only bypass missing CVSS when min_cvss == 0 or kev_only.
            if not (is_kev and rule.get("kev_only")):
                return False
        elif float(cvss) < min_cvss:
            return False

    vendor_tokens = _tokenize_keywords(rule.get("vendor_keyword", ""))
    product_tokens = _tokenize_keywords(rule.get("product_keyword", ""))

    cpe_list = vuln.get("cpe_matches")
    if isinstance(cpe_list, str):
        cpe_list = parse_json_list(cpe_list)
    cpe_text = " ".join(str(c) for c in (cpe_list or []))

    haystack = " ".join(
        [
            str(vuln.get("vendor") or ""),
            str(vuln.get("product") or ""),
            str(vuln.get("title") or ""),
            str(vuln.get("description") or ""),
            cpe_text,
        ]
    ).lower()

    if vendor_tokens and not any(tok in haystack for tok in vendor_tokens):
        return False
    if product_tokens and not any(tok in haystack for tok in product_tokens):
        return False

    return True


def _row_to_rule(row: Any) -> dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "vendor_keyword": row["vendor_keyword"],
        "product_keyword": row["product_keyword"],
        "min_cvss": float(row["min_cvss"]),
        "kev_only": bool(row["kev_only"]),
        "min_blog_sources": int(row["min_blog_sources"] or 0),
        "enabled": bool(row["enabled"]),
        "channel_ids": parse_json_list(row["channel_ids_json"]),
    }


async def evaluate_vulnerabilities(
    db: Database,
    cve_ids: list[str] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Evaluate active watchlist rules against specified CVEs (or all CVEs if None).

    Updates vulnerabilities.matched_rules_json and returns {cve_id: [matched_rule_dicts]}.
    """
    source_counts = await get_cve_blog_source_counts(db)

    async with db.connect() as conn:
        rule_cursor = await conn.execute(
            "SELECT * FROM watchlist_rules WHERE enabled = 1 ORDER BY id ASC"
        )
        rules = [_row_to_rule(r) for r in await rule_cursor.fetchall()]

        if cve_ids is not None:
            unique_ids = sorted({c.strip().upper() for c in cve_ids if c})
            if not unique_ids:
                return {}
            placeholders = ",".join("?" for _ in unique_ids)
            vuln_cursor = await conn.execute(
                f"SELECT * FROM vulnerabilities WHERE cve_id IN ({placeholders})",
                unique_ids,
            )
        else:
            vuln_cursor = await conn.execute("SELECT * FROM vulnerabilities")

        vulns = await vuln_cursor.fetchall()
        ticket_cur = await conn.execute("SELECT DISTINCT cve_id FROM psa_ticket_links")
        ticketed_cves = {r["cve_id"] for r in await ticket_cur.fetchall()}
        matched_map: dict[str, list[dict[str, Any]]] = {}
        pending_updates: list[tuple[str, str, str]] = []

        for v_row in vulns:
            v_dict = dict(v_row)
            v_dict["cpe_matches"] = parse_json_list(v_dict.get("cpe_matches_json"))
            b_count = source_counts.get(v_dict["cve_id"], 0)
            matched_rules = [r for r in rules if evaluate_rule(v_dict, r, blog_source_count=b_count)]
            compact_rules = [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "channel_ids": r["channel_ids"],
                    "min_blog_sources": r["min_blog_sources"],
                }
                for r in matched_rules
            ]

            old_raw_json = v_dict.get("matched_rules_json") or ""
            prev_had_rules = old_raw_json.strip() not in ("", "[]")
            cur_status = str(v_dict.get("status") or "catalog").strip().lower()
            next_status = cur_status
            if matched_rules and cur_status == "catalog":
                next_status = "open"
            elif (
                not matched_rules
                and prev_had_rules
                and cur_status == "open"
                and v_dict["cve_id"] not in ticketed_cves
            ):
                next_status = "catalog"

            new_json = json.dumps(compact_rules)
            if new_json != old_raw_json or next_status != cur_status:
                pending_updates.append((new_json, next_status, v_dict["cve_id"]))
            if matched_rules:
                matched_map[v_dict["cve_id"]] = matched_rules

        if pending_updates:
            await conn.executemany(
                "UPDATE vulnerabilities SET matched_rules_json = ?, status = ? WHERE cve_id = ?",
                pending_updates,
            )
        await conn.commit()

    return matched_map


async def determine_alert_stage(db: Database, cve_id: str, is_kev: bool) -> str | None:
    """Return the next alert stage ('discovered' | 'kev_upgraded') or None if already alerted/seeded."""
    async with db.connect() as conn:
        cursor = await conn.execute(
            "SELECT stage FROM alert_state WHERE cve_id = ?",
            (cve_id,),
        )
        stages = {row["stage"] for row in await cursor.fetchall()}

    if "seeded" in stages:
        return None

    if is_kev:
        if "kev_upgraded" in stages:
            return None
        return "kev_upgraded"

    if "discovered" in stages or "kev_upgraded" in stages:
        return None
    return "discovered"


async def record_alert_state(db: Database, cve_id: str, stage: str, now_iso: str) -> None:
    """Persist stage in alert_state so duplicate alerts are suppressed."""
    stages_to_record = [stage]
    if stage == "kev_upgraded":
        # Ensure a KEV alert also marks 'discovered' so it never emits a non-KEV alert later
        stages_to_record.append("discovered")

    async with db.connect() as conn:
        for st in stages_to_record:
            await conn.execute(
                """
                INSERT INTO alert_state (cve_id, stage, first_alerted_at, last_alerted_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(cve_id, stage) DO UPDATE SET last_alerted_at = excluded.last_alerted_at
                """,
                (cve_id, st, now_iso, now_iso),
            )
        await conn.commit()
