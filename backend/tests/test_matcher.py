"""Unit tests for watchlist matching and stage-aware deduplication."""

from __future__ import annotations

import pytest

from app.database import Database, utc_now_iso
from app.services.matcher import (
    determine_alert_stage,
    evaluate_rule,
    evaluate_vulnerabilities,
    record_alert_state,
)


def test_evaluate_rule_keywords_and_cvss():
    vuln = {
        "cve_id": "CVE-2026-1001",
        "vendor": "Microsoft",
        "product": "Exchange Server",
        "title": "Microsoft Exchange RCE",
        "description": "Remote code execution vulnerability.",
        "cpe_matches": ["cpe:2.3:a:microsoft:exchange_server:2019:*:*:*:*:*:*:*"],
        "cvss_score": 9.8,
        "is_kev": 0,
    }
    rule_match = {
        "enabled": True,
        "vendor_keyword": "cisco, microsoft",
        "product_keyword": "exchange",
        "min_cvss": 8.0,
        "kev_only": False,
    }
    assert evaluate_rule(vuln, rule_match) is True

    rule_kev_only = dict(rule_match, kev_only=True)
    assert evaluate_rule(vuln, rule_kev_only) is False

    rule_high_cvss = dict(rule_match, min_cvss=9.9)
    assert evaluate_rule(vuln, rule_high_cvss) is False


def test_evaluate_rule_missing_cvss_handling():
    kev_no_cvss = {
        "cve_id": "CVE-2026-1002",
        "vendor": "Fortinet",
        "product": "FortiOS",
        "title": "FortiOS Auth Bypass",
        "description": "Bypass",
        "cpe_matches": [],
        "cvss_score": None,
        "is_kev": 1,
    }
    assert evaluate_rule(
        kev_no_cvss,
        {"enabled": True, "vendor_keyword": "", "product_keyword": "", "min_cvss": 7.0, "kev_only": True},
    ) is True
    assert evaluate_rule(
        kev_no_cvss,
        {"enabled": True, "vendor_keyword": "fortinet", "product_keyword": "", "min_cvss": 7.0, "kev_only": False},
    ) is False


@pytest.mark.asyncio
async def test_alert_stage_deduplication_lifecycle(db: Database):
    now = utc_now_iso()
    cve = "CVE-2026-2001"

    # Non-KEV discovery -> 'discovered'
    stage = await determine_alert_stage(db, cve, is_kev=False)
    assert stage == "discovered"
    await record_alert_state(db, cve, stage, now)

    # Duplicate non-KEV poll -> suppressed
    assert await determine_alert_stage(db, cve, is_kev=False) is None

    # Upgraded to CISA KEV -> 'kev_upgraded'
    upgrade_stage = await determine_alert_stage(db, cve, is_kev=True)
    assert upgrade_stage == "kev_upgraded"
    await record_alert_state(db, cve, upgrade_stage, now)

    # Subsequent KEV polls -> suppressed
    assert await determine_alert_stage(db, cve, is_kev=True) is None

    # Seeded KEV -> never alerts
    seeded_cve = "CVE-2021-44228"
    async with db.connect() as conn:
        await conn.execute(
            "INSERT INTO alert_state (cve_id, stage, first_alerted_at, last_alerted_at) VALUES (?, 'seeded', ?, ?)",
            (seeded_cve, now, now),
        )
        await conn.commit()
    assert await determine_alert_stage(db, seeded_cve, is_kev=True) is None


@pytest.mark.asyncio
async def test_evaluate_vulnerabilities_persists_matches(db: Database):
    now = utc_now_iso()
    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO watchlist_rules (name, vendor_keyword, product_keyword, min_cvss, kev_only, enabled, channel_ids_json, created_at, updated_at)
            VALUES ('Microsoft Rule', 'microsoft', '', 7.0, 0, 1, '[]', ?, ?)
            """,
            (now, now),
        )
        await conn.execute(
            """
            INSERT INTO vulnerabilities (cve_id, title, description, vendor, product, cvss_score, severity, is_kev, created_at, updated_at)
            VALUES ('CVE-2026-3001', 'MS Bug', 'Desc', 'Microsoft', 'Windows', 8.8, 'HIGH', 0, ?, ?)
            """,
            (now, now),
        )
        await conn.commit()

    matches = await evaluate_vulnerabilities(db, ["CVE-2026-3001"])
    assert "CVE-2026-3001" in matches
    assert matches["CVE-2026-3001"][0]["name"] == "Microsoft Rule"
