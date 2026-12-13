"""FastAPI application entrypoint serving /api/* and compiled static SPA."""

from __future__ import annotations

import logging
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI, HTTPException
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app import __version__
from app.api import admin, alerts, auth, channels, companies, feeds, health, ninjaone, settings, users, vulnerabilities, watchlist
from app.config import AppConfig, load_config
from app.database import Database, utc_now_iso
from app.pollers.http_client import create_http_client
from app.security.middleware import SecurityMiddleware
from app.security.passwords import hash_password
from app.services.scheduler import BackgroundScheduler
from app.utils import net_guard
from app.utils.redact import RedactingFilter

logger = logging.getLogger("vulnpulse")


def create_app(config: AppConfig | None = None) -> FastAPI:
    cfg = config or load_config()
    logging.basicConfig(
        level=getattr(logging, cfg.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    redacting_filter = RedactingFilter()
    for handler in logging.getLogger().handlers:
        handler.addFilter(redacting_filter)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        net_guard.configure(cfg.allow_private_targets)
        db = Database(cfg.db_path)
        await db.init(cfg)
        http_client = create_http_client()
        scheduler = BackgroundScheduler(db, http_client, cfg)

        app.state.config = cfg
        app.state.db = db
        app.state.http_client = http_client
        app.state.scheduler = scheduler
        app.state.start_time = time.monotonic()
        app.state.setup_token = ""

        if cfg.auth_mode == "local":
            async with db.connect() as conn:
                u_cur = await conn.execute("SELECT COUNT(*) FROM users")
                user_count = int((await u_cur.fetchone())[0] or 0)
            if user_count == 0:
                if cfg.admin_password:
                    if len(cfg.admin_password) < 12:
                        logger.warning("ADMIN_PASSWORD is shorter than 12 characters; consider setting a stronger password.")
                    now = utc_now_iso()
                    pw_hash = hash_password(cfg.admin_password)
                    async with db.connect() as conn:
                        await conn.execute(
                            """
                            INSERT INTO users (
                                username, display_name, password_hash, role, enabled,
                                must_change_password, created_at, updated_at
                            ) VALUES (?, ?, ?, 'admin', 1, 0, ?, ?)
                            """,
                            (cfg.admin_username, cfg.admin_username, pw_hash, now, now),
                        )
                        await conn.commit()
                    await db.set_setting("admin_username", cfg.admin_username)
                    await db.set_setting("admin_password_hash", pw_hash)
                    logger.info(
                        "Admin account '%s' initialized from ADMIN_PASSWORD; you can remove it from the environment.",
                        cfg.admin_username,
                    )
                else:
                    token = secrets.token_urlsafe(18)
                    app.state.setup_token = token
                    logger.warning(
                        "================================================================\n"
                        "First-run setup token: %s\n"
                        "(open the web UI to create the admin account)\n"
                        "================================================================",
                        token,
                    )
        else:
            logger.warning("AUTH_MODE=none: built-in authentication is disabled; ensure an external reverse proxy protects access.")

        if not cfg.disable_scheduler:
            await scheduler.start()

        try:
            yield
        finally:
            if not cfg.disable_scheduler:
                await scheduler.stop()
            await http_client.aclose()

    app = FastAPI(
        title="VulnPulse",
        description="Lightweight self-hosted threat intelligence and vulnerability alerting platform.",
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs" if cfg.enable_api_docs else None,
        redoc_url="/redoc" if cfg.enable_api_docs else None,
        openapi_url="/openapi.json" if cfg.enable_api_docs else None,
    )

    app.add_middleware(GZipMiddleware, minimum_size=500)
    app.add_middleware(SecurityMiddleware)
    if "*" not in cfg.allowed_hosts:
        allowed = list(dict.fromkeys([*cfg.allowed_hosts, "localhost", "127.0.0.1"]))
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed)

    for router in (
        auth.router,
        users.router,
        health.router,
        vulnerabilities.router,
        watchlist.router,
        channels.router,
        feeds.router,
        alerts.router,
        settings.router,
        admin.router,
        companies.router,
        ninjaone.router,
    ):
        app.include_router(router, prefix="/api")

    static_dir: Path = cfg.static_dir
    assets_dir = static_dir / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    if static_dir.is_dir():
        index_file = static_dir / "index.html"

        @app.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa(full_path: str) -> FileResponse:
            if full_path.startswith("api/") or full_path == "api":
                raise HTTPException(status_code=404, detail="Not found")
            if not cfg.enable_api_docs and (
                full_path in {"docs", "redoc", "openapi.json"}
                or full_path.startswith(("docs/", "redoc/"))
            ):
                raise HTTPException(status_code=404, detail="Not found")
            candidate = (static_dir / full_path).resolve()
            try:
                candidate.relative_to(static_dir.resolve())
            except ValueError as exc:
                raise HTTPException(status_code=404, detail="Not found") from exc

            if full_path and candidate.is_file():
                return FileResponse(candidate, headers={"Cache-Control": "public, max-age=3600"})
            if index_file.is_file():
                return FileResponse(index_file, headers={"Cache-Control": "no-cache"})
            raise HTTPException(status_code=404, detail="Frontend bundle not found")

    return app


app = create_app()
