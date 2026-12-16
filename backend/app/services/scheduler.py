"""Lightweight native asyncio background polling scheduler."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from app.database import Database, utc_now_iso
from app.notifiers import decrypt_channel_config
from app.pollers.cisa_kev import poll_cisa_kev
from app.pollers.epss import enrich_epss_backfill, enrich_epss_for_cves
from app.pollers.nvd_cve import poll_nvd_cves
from app.pollers.rss_poller import poll_rss_feeds
from app.services.audit import prune_old_audit_logs, record_audit
from app.services.backup import create_backup
from app.services.company_sync import normalize_company_sync_types, sync_connectwise_companies
from app.services.dispatcher import flush_email_digests
from app.services.ninjaone import sync_ninjaone_inventory
from app.services.psa_sync import sync_psa_tickets_to_vulnpulse
from app.utils.redact import redact_secrets

logger = logging.getLogger("vulnpulse.scheduler")


class BackgroundScheduler:
    """Manages periodic async background polling loops with per-job locks."""

    def __init__(self, db: Database, client: httpx.AsyncClient, config: Any = None):
        self.db = db
        self.client = client
        self.config = config
        self._stop_event = asyncio.Event()
        self._tasks: list[asyncio.Task[Any]] = []
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._locks: dict[str, asyncio.Lock] = {
            "cisa_kev": asyncio.Lock(),
            "nvd_cve": asyncio.Lock(),
            "epss_sync": asyncio.Lock(),
            "rss_feeds": asyncio.Lock(),
            "psa_sync": asyncio.Lock(),
            "cw_company_sync": asyncio.Lock(),
            "ninjaone_sync": asyncio.Lock(),
            "backup": asyncio.Lock(),
            "digest": asyncio.Lock(),
        }
        self._status: dict[str, dict[str, Any]] = {
            "cisa_kev": {"running": False, "last_run_at": None, "next_run_at": None, "last_result": None, "last_error": None},
            "nvd_cve": {"running": False, "last_run_at": None, "next_run_at": None, "last_result": None, "last_error": None},
            "epss_sync": {"running": False, "last_run_at": None, "next_run_at": None, "last_result": None, "last_error": None},
            "rss_feeds": {"running": False, "last_run_at": None, "next_run_at": None, "last_result": None, "last_error": None},
            "psa_sync": {"running": False, "last_run_at": None, "next_run_at": None, "last_result": None, "last_error": None},
            "cw_company_sync": {"running": False, "last_run_at": None, "next_run_at": None, "last_result": None, "last_error": None},
            "ninjaone_sync": {"running": False, "last_run_at": None, "next_run_at": None, "last_result": None, "last_error": None},
            "backup": {"running": False, "last_run_at": None, "next_run_at": None, "last_result": None, "last_error": None},
        }

    def status(self) -> dict[str, dict[str, Any]]:
        return {k: dict(v) for k, v in self._status.items()}

    async def start(self) -> None:
        self._stop_event.clear()
        self._tasks = [
            asyncio.create_task(self._startup_bootstrap(), name="vp-bootstrap"),
            asyncio.create_task(self._loop_job("cisa_kev", "kev_poll_interval_minutes", 15, initial_delay=10), name="vp-kev"),
            asyncio.create_task(self._loop_job("nvd_cve", "nvd_poll_interval_minutes", 30, initial_delay=25), name="vp-nvd"),
            asyncio.create_task(self._loop_job("epss_sync", "epss_sync_interval_minutes", 1440, initial_delay=30), name="vp-epss"),
            asyncio.create_task(self._loop_job("rss_feeds", "rss_poll_interval_minutes", 30, initial_delay=15), name="vp-rss"),
            asyncio.create_task(self._loop_job("psa_sync", "psa_sync_interval_minutes", 5, initial_delay=20), name="vp-psa-sync"),
            asyncio.create_task(self._loop_job("cw_company_sync", "cw_company_sync_interval_minutes", 1440, initial_delay=50), name="vp-cw-company-sync"),
            asyncio.create_task(self._loop_job("ninjaone_sync", "ninjaone_sync_interval_minutes", 240, initial_delay=35), name="vp-ninjaone-sync"),
            asyncio.create_task(self._backup_loop(), name="vp-backup"),
            asyncio.create_task(self._digest_loop(), name="vp-digest"),
        ]

    async def stop(self) -> None:
        self._stop_event.set()
        all_tasks = [*self._tasks, *self._bg_tasks]
        for task in all_tasks:
            task.cancel()
        if all_tasks:
            await asyncio.gather(*all_tasks, return_exceptions=True)
        self._tasks.clear()
        self._bg_tasks.clear()

    def schedule_epss_for_cves(self, cve_ids: list[str]) -> asyncio.Task[Any] | None:
        if not cve_ids or self._stop_event.is_set() or not self._tasks:
            return None

        async def _run() -> None:
            try:
                async with self._locks["epss_sync"]:
                    await enrich_epss_for_cves(self.db, self.client, cve_ids)
            except asyncio.CancelledError:
                return
            except Exception as exc:
                logger.warning("Background EPSS enrichment failed: %s", exc)

        task = asyncio.create_task(_run(), name="vp-epss-watchlist")
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)
        return task

    async def _startup_bootstrap(self) -> None:
        """Auto-seed existing CISA KEVs on first boot if enabled."""
        try:
            await asyncio.sleep(2)
            if self._stop_event.is_set():
                return
            auto_seed = (await self.db.get_setting("auto_seed_on_first_run", "true")).lower() == "true"
            kev_seeded = (await self.db.get_setting("kev_seeded", "false")).lower() == "true"
            if auto_seed and not kev_seeded:
                async with self._locks["cisa_kev"]:
                    self._status["cisa_kev"]["running"] = True
                    try:
                        res = await poll_cisa_kev(self.db, self.client, seed_mode=True)
                        now = utc_now_iso()
                        self._status["cisa_kev"]["last_run_at"] = now
                        self._status["cisa_kev"]["last_result"] = res
                        self._status["cisa_kev"]["last_error"] = None
                        try:
                            await self.db.set_setting("last_sync_at_cisa_kev", now)
                            await self.db.set_setting("last_sync_error_cisa_kev", "")
                        except Exception:
                            pass
                    except Exception as exc:
                        err = redact_secrets(str(exc))[:300]
                        self._status["cisa_kev"]["last_error"] = err
                        try:
                            await self.db.set_setting("last_sync_error_cisa_kev", err)
                        except Exception:
                            pass
                        logger.warning("Initial CISA KEV auto-seed failed: %s", exc)
                    finally:
                        self._status["cisa_kev"]["running"] = False
        except asyncio.CancelledError:
            return

    async def _sleep_or_stop(self, seconds: float) -> bool:
        try:
            await asyncio.wait_for(self._stop_event.wait(), timeout=max(1.0, seconds))
            return False
        except asyncio.TimeoutError:
            return True

    async def _loop_job(
        self,
        job_name: str,
        interval_setting_key: str,
        default_minutes: int,
        initial_delay: int,
    ) -> None:
        if not await self._sleep_or_stop(initial_delay):
            return

        while not self._stop_event.is_set():
            await self.run_job(job_name)
            raw_min = await self.db.get_setting(interval_setting_key, str(default_minutes))
            try:
                minutes = max(1, int(raw_min))
            except ValueError:
                minutes = default_minutes
            next_dt = datetime.now(timezone.utc) + timedelta(minutes=minutes)
            self._status[job_name]["next_run_at"] = next_dt.replace(microsecond=0).isoformat()
            if not await self._sleep_or_stop(minutes * 60):
                break

    async def _run_backup_once(self) -> dict[str, Any]:
        db_path = self.config.db_path if self.config else self.db.db_path
        data_dir = self.config.data_dir if self.config else self.db.db_path.parent
        raw_keep = await self.db.get_setting("backup_retention_count", "7")
        raw_ret = await self.db.get_setting("retention_days", "180")
        try:
            keep_count = max(1, int(raw_keep))
        except ValueError:
            keep_count = 7
        try:
            ret_days = max(7, int(raw_ret))
        except ValueError:
            ret_days = 180

        res = await create_backup(db_path, data_dir, keep_count=keep_count)
        pruned_audit = await prune_old_audit_logs(self.db, retention_days=ret_days)
        res["audit_pruned"] = pruned_audit
        await record_audit(
            self.db,
            action="backup.scheduled",
            category="system",
            target=res["filename"],
            detail=f"Scheduled backup created ({res['size_bytes']} bytes, pruned {res['pruned']}).",
            actor="scheduler",
        )
        return res

    async def _run_cw_company_sync(self, force: bool = False) -> dict[str, Any]:
        async with self.db.connect() as conn:
            cur = await conn.execute(
                "SELECT id, enabled, config_json FROM notification_channels WHERE channel_type = 'connectwise' ORDER BY enabled DESC, id ASC LIMIT 1"
            )
            ch = await cur.fetchone()
        if not ch:
            return {"status": "skipped", "reason": "no_connectwise"}
        if not ch["enabled"] and not force:
            return {"status": "disabled"}
        cfg = decrypt_channel_config(self.db.secret_box, "connectwise", ch["config_json"])
        types_sel = normalize_company_sync_types(cfg.get("company_sync_types"))
        sync_all = bool(cfg.get("company_sync_all_types", False))
        if not types_sel and not sync_all and not force:
            return {"status": "skipped", "reason": "no_company_types_selected"}
        return await sync_connectwise_companies(self.db, self.client, channel_id=int(ch["id"]))

    async def _backup_loop(self) -> None:
        if not await self._sleep_or_stop(45):
            return
        while not self._stop_event.is_set():
            enabled = (await self.db.get_setting("backup_enabled", "true")).lower() == "true"
            raw_hours = await self.db.get_setting("backup_interval_hours", "24")
            try:
                hours = max(1, int(raw_hours))
            except ValueError:
                hours = 24
            if enabled:
                await self.run_job("backup")
            next_dt = datetime.now(timezone.utc) + timedelta(hours=hours)
            self._status["backup"]["next_run_at"] = next_dt.replace(microsecond=0).isoformat()
            if not await self._sleep_or_stop(hours * 3600):
                break

    async def _digest_loop(self) -> None:
        while not self._stop_event.is_set():
            raw_min = await self.db.get_setting("smtp_digest_interval_minutes", "60")
            try:
                minutes = max(5, int(raw_min))
            except ValueError:
                minutes = 60
            if not await self._sleep_or_stop(minutes * 60):
                break
            async with self._locks["digest"]:
                try:
                    await flush_email_digests(self.db)
                except Exception as exc:
                    logger.warning("Email digest flush error: %s", exc)

    async def run_job(self, job_name: str, force: bool = False) -> dict[str, Any]:
        if job_name not in self._locks:
            raise ValueError(f"Unknown job: {job_name}")

        lock = self._locks[job_name]
        if lock.locked() and not force:
            return {"status": "already_running"}

        async with lock:
            self._status[job_name]["running"] = True
            try:
                if job_name == "cisa_kev":
                    auto_seed = (await self.db.get_setting("auto_seed_on_first_run", "true")).lower() == "true"
                    kev_seeded = (await self.db.get_setting("kev_seeded", "false")).lower() == "true"
                    use_seed = auto_seed and not kev_seeded and not force
                    res = await poll_cisa_kev(self.db, self.client, seed_mode=use_seed, force=force)
                elif job_name == "nvd_cve":
                    res = await poll_nvd_cves(self.db, self.client, force=force)
                elif job_name == "epss_sync":
                    res = await enrich_epss_backfill(self.db, self.client, force=force)
                elif job_name == "rss_feeds":
                    res = await poll_rss_feeds(self.db, self.client, force=force)
                elif job_name == "psa_sync":
                    res = await sync_psa_tickets_to_vulnpulse(self.db, self.client, force=force)
                elif job_name == "cw_company_sync":
                    res = await self._run_cw_company_sync(force=force)
                elif job_name == "ninjaone_sync":
                    enabled = (await self.db.get_setting("ninjaone_enabled", "false")).lower() == "true"
                    if enabled or force:
                        res = await sync_ninjaone_inventory(self.db, self.client)
                    else:
                        res = {"status": "disabled"}
                elif job_name == "backup":
                    res = await self._run_backup_once()
                else:
                    res = {"status": "ok"}
                now = utc_now_iso()
                self._status[job_name]["last_run_at"] = now
                self._status[job_name]["last_result"] = res
                self._status[job_name]["last_error"] = None
                if not (isinstance(res, dict) and res.get("status") in ("disabled", "skipped")):
                    try:
                        await self.db.set_setting(f"last_sync_at_{job_name}", now)
                        await self.db.set_setting(f"last_sync_error_{job_name}", "")
                    except Exception:
                        pass
                return res
            except Exception as exc:
                err = redact_secrets(str(exc))[:300]
                self._status[job_name]["last_run_at"] = utc_now_iso()
                self._status[job_name]["last_error"] = err
                try:
                    await self.db.set_setting(f"last_sync_error_{job_name}", err)
                except Exception:
                    pass
                logger.warning("Scheduler job '%s' error: %s", job_name, err)
                return {"status": "error", "error": err}
            finally:
                self._status[job_name]["running"] = False
