"""Application settings endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request

from app.models import SettingsOut, SettingsUpdate
from app.notifiers.base import MASK_SENTINEL
from app.security.rbac import require_role
from app.services.audit import record_audit_from_request

router = APIRouter(
    prefix="/settings",
    tags=["settings"],
    dependencies=[Depends(require_role("admin"))],
)


def _to_settings_out(raw: dict[str, str]) -> SettingsOut:
    nvd_key = raw.get("nvd_api_key", "")
    return SettingsOut(
        kev_poll_interval_minutes=int(raw.get("kev_poll_interval_minutes", "15") or 15),
        nvd_poll_interval_minutes=int(raw.get("nvd_poll_interval_minutes", "30") or 30),
        rss_poll_interval_minutes=int(raw.get("rss_poll_interval_minutes", "30") or 30),
        psa_sync_interval_minutes=int(raw.get("psa_sync_interval_minutes", "5") or 5),
        nvd_api_key=MASK_SENTINEL if nvd_key else "",
        nvd_api_key_set=bool(nvd_key),
        auto_seed_on_first_run=raw.get("auto_seed_on_first_run", "true").lower() == "true",
        kev_seeded=raw.get("kev_seeded", "false").lower() == "true",
        kev_seeded_at=raw.get("kev_seeded_at", ""),
        kev_seeded_count=int(raw.get("kev_seeded_count", "0") or 0),
        nvd_last_mod_watermark=raw.get("nvd_last_mod_watermark", ""),
        retention_days=int(raw.get("retention_days", "180") or 180),
        public_url=raw.get("public_url", "http://localhost:8080"),
        smtp_digest_enabled=raw.get("smtp_digest_enabled", "false").lower() == "true",
        smtp_digest_interval_minutes=int(raw.get("smtp_digest_interval_minutes", "60") or 60),
        backup_enabled=raw.get("backup_enabled", "true").lower() == "true",
        backup_interval_hours=int(raw.get("backup_interval_hours", "24") or 24),
        backup_retention_count=int(raw.get("backup_retention_count", "7") or 7),
    )


@router.get("", response_model=SettingsOut)
async def get_settings(request: Request) -> SettingsOut:
    db = request.app.state.db
    raw = await db.get_all_settings()
    return _to_settings_out(raw)


@router.put("", response_model=SettingsOut)
async def update_settings(body: SettingsUpdate, request: Request) -> SettingsOut:
    db = request.app.state.db
    if body.kev_poll_interval_minutes is not None:
        await db.set_setting("kev_poll_interval_minutes", str(body.kev_poll_interval_minutes))
    if body.nvd_poll_interval_minutes is not None:
        await db.set_setting("nvd_poll_interval_minutes", str(body.nvd_poll_interval_minutes))
    if body.rss_poll_interval_minutes is not None:
        await db.set_setting("rss_poll_interval_minutes", str(body.rss_poll_interval_minutes))
    if body.psa_sync_interval_minutes is not None:
        await db.set_setting("psa_sync_interval_minutes", str(body.psa_sync_interval_minutes))
    if body.nvd_api_key is not None and body.nvd_api_key != MASK_SENTINEL:
        await db.set_secret_setting("nvd_api_key", body.nvd_api_key.strip())
    if body.auto_seed_on_first_run is not None:
        await db.set_setting("auto_seed_on_first_run", "true" if body.auto_seed_on_first_run else "false")
    if body.retention_days is not None:
        await db.set_setting("retention_days", str(body.retention_days))
    if body.public_url is not None:
        clean_pub = body.public_url.strip().rstrip("/")
        if clean_pub and not clean_pub.lower().startswith(("http://", "https://")):
            raise HTTPException(status_code=400, detail="public_url must start with http:// or https://")
        await db.set_setting("public_url", clean_pub or "http://localhost:8080")
    if body.smtp_digest_enabled is not None:
        await db.set_setting("smtp_digest_enabled", "true" if body.smtp_digest_enabled else "false")
    if body.smtp_digest_interval_minutes is not None:
        await db.set_setting("smtp_digest_interval_minutes", str(body.smtp_digest_interval_minutes))
    if body.backup_enabled is not None:
        await db.set_setting("backup_enabled", "true" if body.backup_enabled else "false")
    if body.backup_interval_hours is not None:
        await db.set_setting("backup_interval_hours", str(body.backup_interval_hours))
    if body.backup_retention_count is not None:
        await db.set_setting("backup_retention_count", str(body.backup_retention_count))

    await record_audit_from_request(
        request,
        action="settings.updated",
        category="config",
        target="settings",
        detail="Updated system configuration settings.",
    )
    raw = await db.get_all_settings()
    return _to_settings_out(raw)
