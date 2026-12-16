"""Health, statistics, and scheduler control endpoints."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request

from app import __version__
from app.database import get_memory_rss_mb
from app.notifiers import decrypt_channel_config
from app.security.rbac import has_role, require_role
from app.services.blog_mentions import get_cve_blog_source_counts
from app.services.company_sync import normalize_company_sync_types

router = APIRouter(tags=["health"])


def _parse_iso_utc(raw: str | None) -> datetime | None:
    text = (raw or "").strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _pick_latest_iso(*candidates: str | None) -> str:
    best_raw = ""
    best_dt: datetime | None = None
    for cand in candidates:
        dt = _parse_iso_utc(cand)
        if dt is not None and (best_dt is None or dt > best_dt):
            best_dt = dt
            best_raw = (cand or "").strip()
    return best_raw


def _compute_freshness(
    *,
    enabled: bool,
    running: bool,
    last_sync_at: str,
    last_error: str,
    interval_minutes: int,
    now: datetime,
) -> str:
    if running:
        return "syncing"
    if not enabled:
        return "disabled"
    if last_error:
        return "error"
    parsed = _parse_iso_utc(last_sync_at)
    if parsed is None:
        return "pending"
    stale_after_seconds = max(interval_minutes * 2, 15) * 60
    if (now - parsed).total_seconds() > stale_after_seconds:
        return "stale"
    return "fresh"


@router.get("/health")
async def health(request: Request) -> dict[str, Any]:
    cfg = request.app.state.config
    user = getattr(request.state, "user", None)
    if cfg.auth_mode == "local" and not user:
        return {"status": "ok"}

    db = request.app.state.db
    metrics = await db.get_health_metrics()
    uptime = round(time.monotonic() - request.app.state.start_time, 2)
    return {
        "status": "ok",
        "version": __version__,
        "uptime_seconds": uptime,
        "db_wal_mode": metrics["db_wal_mode"],
        "db_size_bytes": metrics["db_size_bytes"],
        "memory_rss_mb": get_memory_rss_mb(),
    }


@router.get("/stats")
async def stats(request: Request) -> dict[str, Any]:
    db = request.app.state.db
    cutoff_24h = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()

    async with db.connect() as conn:
        async def scalar(sql: str, params: tuple[Any, ...] = ()) -> int:
            cur = await conn.execute(sql, params)
            row = await cur.fetchone()
            return int(row[0]) if row and row[0] is not None else 0

        total_vulns = await scalar("SELECT COUNT(*) FROM vulnerabilities")
        total_kevs = await scalar("SELECT COUNT(*) FROM vulnerabilities WHERE is_kev = 1")
        matched_vulns = await scalar(
            "SELECT COUNT(*) FROM vulnerabilities WHERE matched_rules_json != '[]'"
        )
        open_matched = await scalar(
            "SELECT COUNT(*) FROM vulnerabilities WHERE matched_rules_json != '[]' AND status = 'open'"
        )
        open_tracked = await scalar("SELECT COUNT(*) FROM vulnerabilities WHERE status = 'open'")
        catalog_vulns = await scalar("SELECT COUNT(*) FROM vulnerabilities WHERE status = 'catalog'")
        open_kevs = await scalar("SELECT COUNT(*) FROM vulnerabilities WHERE is_kev = 1 AND status = 'open'")
        critical_open = await scalar(
            "SELECT COUNT(*) FROM vulnerabilities WHERE severity = 'CRITICAL' AND status = 'open'"
        )
        active_rules = await scalar("SELECT COUNT(*) FROM watchlist_rules WHERE enabled = 1")
        enabled_channels = await scalar("SELECT COUNT(*) FROM notification_channels WHERE enabled = 1")
        enabled_feeds = await scalar("SELECT COUNT(*) FROM rss_feeds WHERE enabled = 1")
        psa_enabled_count = await scalar(
            "SELECT COUNT(*) FROM notification_channels WHERE channel_type = 'connectwise' AND enabled = 1"
        )
        psa_open_tickets = await scalar("SELECT COUNT(*) FROM psa_ticket_links WHERE remote_closed = 0")
        psa_total_tickets = await scalar("SELECT COUNT(*) FROM psa_ticket_links")
        alerts_24h = await scalar(
            "SELECT COUNT(*) FROM alert_history WHERE status = 'sent' AND created_at >= ?",
            (cutoff_24h,),
        )
        alerts_total = await scalar("SELECT COUNT(*) FROM alert_history WHERE status = 'sent'")
        failed_alerts_24h = await scalar(
            "SELECT COUNT(*) FROM alert_history WHERE status = 'failed' AND stage != 'test' AND created_at >= ?",
            (cutoff_24h,),
        )
        failed_alerts_total = await scalar(
            "SELECT COUNT(*) FROM alert_history WHERE status = 'failed' AND stage != 'test'"
        )

        sev_cur = await conn.execute(
            "SELECT severity, COUNT(*) AS cnt FROM vulnerabilities GROUP BY severity"
        )
        severity_breakdown = {r["severity"]: int(r["cnt"]) for r in await sev_cur.fetchall()}

        rss_last_cur = await conn.execute("SELECT MAX(last_polled_at) FROM rss_feeds WHERE enabled = 1")
        rss_last_row = await rss_last_cur.fetchone()
        rss_last_polled_at = str(rss_last_row[0] or "") if rss_last_row else ""

        epss_scored_count = await scalar("SELECT COUNT(*) FROM vulnerabilities WHERE epss_score IS NOT NULL")
        epss_last_cur = await conn.execute("SELECT MAX(epss_updated_at) FROM vulnerabilities")
        epss_last_row = await epss_last_cur.fetchone()
        epss_last_updated_at = str(epss_last_row[0] or "") if epss_last_row else ""

        cw_company_count = await scalar("SELECT COUNT(*) FROM cw_companies")
        ninjaone_device_count = await scalar("SELECT COALESCE(SUM(device_count), 0) FROM ninjaone_orgs")

        cw_ch_cur = await conn.execute(
            """
            SELECT enabled, config_json
            FROM notification_channels
            WHERE channel_type = 'connectwise'
            ORDER BY enabled DESC, id ASC
            LIMIT 1
            """
        )
        cw_ch_row = await cw_ch_cur.fetchone()

    trending_cves = len(await get_cve_blog_source_counts(db))
    kev_seeded = (await db.get_setting("kev_seeded", "false")).lower() == "true"
    kev_seeded_count = int(await db.get_setting("kev_seeded_count", "0") or 0)
    kev_seeded_at = await db.get_setting("kev_seeded_at", "")
    ninjaone_enabled = (await db.get_setting("ninjaone_enabled", "false")).lower() == "true"
    ninjaone_last_sync_at = await db.get_setting("ninjaone_last_sync_at", "")
    ninjaone_last_error = await db.get_setting("ninjaone_last_error", "")
    cw_companies_last_sync_at = await db.get_setting("cw_companies_last_sync_at", "")
    cw_companies_last_error = await db.get_setting("cw_companies_last_error", "")

    cw_company_sync_enabled = False
    if cw_ch_row:
        cw_cfg = decrypt_channel_config(db.secret_box, "connectwise", cw_ch_row["config_json"])
        cw_types = normalize_company_sync_types(cw_cfg.get("company_sync_types"))
        cw_all = bool(cw_cfg.get("company_sync_all_types", False))
        cw_company_sync_enabled = bool(cw_ch_row["enabled"]) and (bool(cw_types) or cw_all or cw_company_count > 0)

    async def _interval(key: str, default_val: int) -> int:
        raw = await db.get_setting(key, str(default_val))
        try:
            return max(1, int(raw))
        except ValueError:
            return default_val

    kev_interval = await _interval("kev_poll_interval_minutes", 15)
    nvd_interval = await _interval("nvd_poll_interval_minutes", 30)
    epss_interval = await _interval("epss_sync_interval_minutes", 1440)
    rss_interval = await _interval("rss_poll_interval_minutes", 30)
    psa_interval = await _interval("psa_sync_interval_minutes", 5)
    cw_co_interval = await _interval("cw_company_sync_interval_minutes", 1440)
    ninja_interval = await _interval("ninjaone_sync_interval_minutes", 240)

    scheduler = getattr(request.app.state, "scheduler", None)
    sched_map = scheduler.status() if scheduler else {}
    now_dt = datetime.now(timezone.utc)

    source_specs = [
        (
            "cisa_kev",
            "CISA KEV",
            True,
            kev_interval,
            [kev_seeded_at],
            "",
            f"{total_kevs:,} KEVs",
            "vulnerabilities",
        ),
        (
            "nvd_cve",
            "NVD CVEs",
            True,
            nvd_interval,
            [],
            "",
            f"{total_vulns:,} CVEs",
            "vulnerabilities",
        ),
        (
            "epss_sync",
            "FIRST EPSS",
            True,
            epss_interval,
            [epss_last_updated_at],
            "",
            f"{epss_scored_count:,} scored",
            "vulnerabilities",
        ),
        (
            "rss_feeds",
            "Feeds & Blogs",
            enabled_feeds > 0,
            rss_interval,
            [rss_last_polled_at],
            "",
            f"{enabled_feeds} active",
            "feeds",
        ),
        (
            "psa_sync",
            "ConnectWise PSA",
            psa_enabled_count > 0,
            psa_interval,
            [],
            "",
            f"{psa_open_tickets} open" if psa_enabled_count > 0 else "Off",
            "integrations",
        ),
        (
            "cw_company_sync",
            "CW Companies",
            cw_company_sync_enabled,
            cw_co_interval,
            [cw_companies_last_sync_at],
            cw_companies_last_error,
            f"{cw_company_count} synced" if cw_company_count > 0 else ("Ready" if cw_company_sync_enabled else ("Select types" if psa_enabled_count > 0 else "Off")),
            "integrations",
        ),
        (
            "ninjaone_sync",
            "NinjaOne RMM",
            ninjaone_enabled,
            ninja_interval,
            [ninjaone_last_sync_at],
            ninjaone_last_error,
            f"{ninjaone_device_count:,} devices" if ninjaone_enabled else "Off",
            "integrations",
        ),
    ]

    sync_sources: list[dict[str, Any]] = []
    for job_id, label, is_enabled, interval_min, extra_ts, extra_err, detail_text, target_tab in source_specs:
        st = sched_map.get(job_id) or {}
        persisted_ts = await db.get_setting(f"last_sync_at_{job_id}", "")
        persisted_err = await db.get_setting(f"last_sync_error_{job_id}", "")
        last_sync_at = _pick_latest_iso(st.get("last_run_at"), persisted_ts, *extra_ts)

        # If a newer direct sync (outside the scheduler) cleared its own error, do not let an older scheduler error linger.
        latest_sched_ts = _pick_latest_iso(st.get("last_run_at"), persisted_ts)
        latest_extra_ts = _pick_latest_iso(*extra_ts)
        sched_dt = _parse_iso_utc(latest_sched_ts)
        extra_dt = _parse_iso_utc(latest_extra_ts)
        if extra_dt and (sched_dt is None or extra_dt > sched_dt):
            last_error = str(extra_err or "").strip()
        else:
            last_error = str(st.get("last_error") or persisted_err or extra_err or "").strip()

        running = bool(st.get("running", False))
        freshness = _compute_freshness(
            enabled=is_enabled,
            running=running,
            last_sync_at=last_sync_at,
            last_error=last_error,
            interval_minutes=interval_min,
            now=now_dt,
        )
        sync_sources.append(
            {
                "id": job_id,
                "label": label,
                "enabled": is_enabled,
                "running": running,
                "last_sync_at": last_sync_at,
                "next_run_at": st.get("next_run_at") or "",
                "interval_minutes": interval_min,
                "last_error": last_error,
                "freshness": freshness,
                "detail": detail_text,
                "target_tab": target_tab,
            }
        )

    return {
        "total_vulnerabilities": total_vulns,
        "total_kevs": total_kevs,
        "open_kevs": open_kevs,
        "critical_open": critical_open,
        "trending_cves": trending_cves,
        "matched_vulnerabilities": matched_vulns,
        "open_matched_vulnerabilities": open_matched,
        "open_tracked": open_tracked,
        "catalog_vulnerabilities": catalog_vulns,
        "active_rules": active_rules,
        "enabled_channels": enabled_channels,
        "enabled_feeds": enabled_feeds,
        "psa_enabled": psa_enabled_count > 0,
        "psa_open_tickets": psa_open_tickets,
        "psa_total_tickets": psa_total_tickets,
        "alerts_sent_24h": alerts_24h,
        "alerts_sent_total": alerts_total,
        "failed_alerts_24h": failed_alerts_24h,
        "failed_alerts_total": failed_alerts_total,
        "severity_breakdown": severity_breakdown,
        "kev_seeded": kev_seeded,
        "kev_seeded_count": kev_seeded_count,
        "kev_seeded_at": kev_seeded_at,
        "scheduler": sched_map,
        "sync_sources": sync_sources,
    }


@router.get("/scheduler/status")
async def scheduler_status(request: Request) -> dict[str, Any]:
    scheduler = getattr(request.app.state, "scheduler", None)
    return scheduler.status() if scheduler else {}


@router.post("/scheduler/trigger/{job_name}", dependencies=[Depends(require_role("analyst"))])
async def trigger_scheduler_job(job_name: str, request: Request, force: bool = True) -> dict[str, Any]:
    scheduler = getattr(request.app.state, "scheduler", None)
    if not scheduler:
        raise HTTPException(status_code=503, detail="Scheduler is disabled.")

    if job_name == "all":
        results = {}
        for name in ("cisa_kev", "nvd_cve", "epss_sync", "rss_feeds", "psa_sync"):
            results[name] = await scheduler.run_job(name, force=force)
        return {"status": "ok", "results": results}

    if job_name not in ("cisa_kev", "nvd_cve", "epss_sync", "rss_feeds", "psa_sync", "cw_company_sync", "ninjaone_sync", "backup"):
        raise HTTPException(status_code=404, detail=f"Unknown job '{job_name}'.")

    if job_name in ("backup", "cw_company_sync", "ninjaone_sync") and not has_role(getattr(request.state, "role", None), "admin"):
        raise HTTPException(status_code=403, detail="Requires 'admin' role or higher.")

    result = await scheduler.run_job(job_name, force=force)
    return {"status": "ok", "job": job_name, "result": result}


_MONTH_ABBR = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _format_month_label(ym: str) -> str:
    try:
        yr_s, mo_s = ym.split("-", 1)
        return f"{_MONTH_ABBR[int(mo_s) - 1]} '{yr_s[-2:]}"
    except (ValueError, IndexError):
        return ym


@router.get("/analytics/trends")
async def analytics_trends(request: Request) -> dict[str, Any]:
    db = request.app.state.db
    now = datetime.now(timezone.utc)
    cur_total_months = now.year * 12 + (now.month - 1)
    last_12_months: list[str] = []
    for offset in range(11, -1, -1):
        m_total = cur_total_months - offset
        yr = m_total // 12
        mo = (m_total % 12) + 1
        last_12_months.append(f"{yr:04d}-{mo:02d}")

    kevs_by_ym: dict[str, int] = {}
    kevs_by_yr: dict[str, int] = {}
    cves_by_ym: dict[str, int] = {}
    cves_by_yr: dict[str, int] = {}

    async with db.connect() as conn:
        kev_cur = await conn.execute(
            """
            SELECT substr(kev_date_added, 1, 7) AS ym, COUNT(*) AS cnt
            FROM vulnerabilities
            WHERE is_kev = 1 AND kev_date_added IS NOT NULL AND kev_date_added != ''
            GROUP BY ym
            """
        )
        for row in await kev_cur.fetchall():
            ym = str(row["ym"] or "")
            if len(ym) == 7 and ym[4] == "-":
                cnt = int(row["cnt"] or 0)
                kevs_by_ym[ym] = kevs_by_ym.get(ym, 0) + cnt
                yr = ym[:4]
                kevs_by_yr[yr] = kevs_by_yr.get(yr, 0) + cnt

        cve_cur = await conn.execute(
            """
            SELECT substr(COALESCE(NULLIF(published_at, ''), created_at), 1, 7) AS ym, COUNT(*) AS cnt
            FROM vulnerabilities
            WHERE COALESCE(NULLIF(published_at, ''), created_at) != ''
            GROUP BY ym
            """
        )
        for row in await cve_cur.fetchall():
            ym = str(row["ym"] or "")
            if len(ym) == 7 and ym[4] == "-":
                cnt = int(row["cnt"] or 0)
                cves_by_ym[ym] = cves_by_ym.get(ym, 0) + cnt
                yr = ym[:4]
                cves_by_yr[yr] = cves_by_yr.get(yr, 0) + cnt

    source_counts = await get_cve_blog_source_counts(db)
    trending_cves_count = sum(1 for cnt in source_counts.values() if cnt >= 2)

    return {
        "kevs_monthly": [
            {"period": ym, "label": _format_month_label(ym), "count": kevs_by_ym.get(ym, 0)}
            for ym in last_12_months
        ],
        "kevs_yearly": [
            {"period": yr, "label": yr, "count": kevs_by_yr[yr]}
            for yr in sorted(kevs_by_yr.keys())
        ],
        "cves_monthly": [
            {"period": ym, "label": _format_month_label(ym), "count": cves_by_ym.get(ym, 0)}
            for ym in last_12_months
        ],
        "cves_yearly": [
            {"period": yr, "label": yr, "count": cves_by_yr[yr]}
            for yr in sorted(cves_by_yr.keys())
        ],
        "trending_cves_count": trending_cves_count,
    }
