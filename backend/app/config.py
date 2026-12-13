"""Environment-driven application configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


@dataclass(frozen=True)
class AppConfig:
    data_dir: Path
    db_path: Path
    port: int
    tz: str
    nvd_api_key: str
    auto_seed_kev: bool
    kev_poll_interval_minutes: int
    nvd_poll_interval_minutes: int
    rss_poll_interval_minutes: int
    public_url: str
    log_level: str
    disable_scheduler: bool
    static_dir: Path
    auth_mode: str = "local"
    admin_username: str = "admin"
    admin_password: str = ""
    session_ttl_hours: int = 168
    cookie_secure: str = "auto"
    allowed_hosts: tuple[str, ...] = ("*",)
    allow_private_targets: bool = False
    secret_key: str = ""
    enable_api_docs: bool = False
    max_request_bytes: int = 2_000_000
    trusted_user_header: str = ""


def load_config() -> AppConfig:
    data_dir = Path(os.getenv("DATA_DIR", "/data"))
    db_override = os.getenv("DB_PATH", "").strip()
    db_path = Path(db_override) if db_override else data_dir / "app.db"
    static_override = os.getenv("STATIC_DIR", "").strip()
    static_dir = Path(static_override) if static_override else Path("/app/static")

    auth_mode = os.getenv("AUTH_MODE", "local").strip().lower()
    if auth_mode not in {"local", "none"}:
        auth_mode = "local"

    cookie_secure = os.getenv("COOKIE_SECURE", "auto").strip().lower()
    if cookie_secure not in {"auto", "true", "false"}:
        cookie_secure = "auto"

    raw_hosts = os.getenv("ALLOWED_HOSTS", "*").strip()
    hosts = tuple(h.strip() for h in raw_hosts.split(",") if h.strip()) or ("*",)

    return AppConfig(
        data_dir=data_dir,
        db_path=db_path,
        port=_env_int("PORT", 8080, minimum=1),
        tz=os.getenv("TZ", "UTC"),
        nvd_api_key=os.getenv("NVD_API_KEY", "").strip(),
        auto_seed_kev=_env_bool("AUTO_SEED_KEV", True),
        kev_poll_interval_minutes=_env_int("KEV_POLL_INTERVAL_MINUTES", 15, minimum=1),
        nvd_poll_interval_minutes=_env_int("NVD_POLL_INTERVAL_MINUTES", 30, minimum=5),
        rss_poll_interval_minutes=_env_int("RSS_POLL_INTERVAL_MINUTES", 30, minimum=5),
        public_url=os.getenv("PUBLIC_URL", "http://localhost:8080").rstrip("/"),
        log_level=os.getenv("LOG_LEVEL", "info").lower(),
        disable_scheduler=_env_bool("DISABLE_SCHEDULER", False),
        static_dir=static_dir,
        auth_mode=auth_mode,
        admin_username=os.getenv("ADMIN_USERNAME", "admin").strip() or "admin",
        admin_password=os.getenv("ADMIN_PASSWORD", ""),
        session_ttl_hours=_env_int("SESSION_TTL_HOURS", 168, minimum=1),
        cookie_secure=cookie_secure,
        allowed_hosts=hosts,
        allow_private_targets=_env_bool("ALLOW_PRIVATE_TARGETS", False),
        secret_key=os.getenv("VULNPULSE_SECRET_KEY", "").strip(),
        enable_api_docs=_env_bool("ENABLE_API_DOCS", False),
        max_request_bytes=_env_int("MAX_REQUEST_BYTES", 2_000_000, minimum=65536),
        trusted_user_header=os.getenv("TRUSTED_USER_HEADER", "").strip(),
    )
