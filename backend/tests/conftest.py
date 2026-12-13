"""Shared pytest fixtures for VulnPulse backend tests."""

from __future__ import annotations

import socket
from pathlib import Path

import httpx
import pytest
import pytest_asyncio

from app.api import auth as auth_api
from app.config import AppConfig
from app.database import Database
from app.main import create_app
from app.utils import net_guard

_TEST_HOST_MAP = {
    "loopback.test": "127.0.0.1",
    "internal.test": "10.0.0.5",
    "metadata.test": "169.254.169.254",
}


@pytest.fixture(autouse=True)
def _mock_network_guard(monkeypatch):
    net_guard.configure(False)
    auth_api._FAILED_LOGINS.clear()

    async def fake_resolve(host: str, port: int) -> list[str]:
        return [_TEST_HOST_MAP.get(host.lower(), "93.184.216.34")]

    def fake_getaddrinfo(host, port, *args, **kwargs):
        ip = _TEST_HOST_MAP.get(str(host).lower(), "93.184.216.34")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, int(port or 0)))]

    monkeypatch.setattr(net_guard, "_resolve", fake_resolve)
    monkeypatch.setattr(net_guard.socket, "getaddrinfo", fake_getaddrinfo)


@pytest.fixture
def test_config(tmp_path: Path) -> AppConfig:
    static_dir = tmp_path / "static"
    static_dir.mkdir(parents=True, exist_ok=True)
    (static_dir / "index.html").write_text("<html><title>VulnPulse</title></html>", encoding="utf-8")
    return AppConfig(
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        port=8080,
        tz="UTC",
        nvd_api_key="",
        auto_seed_kev=False,
        kev_poll_interval_minutes=15,
        nvd_poll_interval_minutes=30,
        rss_poll_interval_minutes=30,
        public_url="http://localhost:8080",
        log_level="warning",
        disable_scheduler=True,
        static_dir=static_dir,
        auth_mode="none",
        secret_key="test-secret-key-for-pytest",
    )


@pytest.fixture
def local_test_config(tmp_path: Path) -> AppConfig:
    static_dir = tmp_path / "static"
    static_dir.mkdir(parents=True, exist_ok=True)
    (static_dir / "index.html").write_text("<html><title>VulnPulse</title></html>", encoding="utf-8")
    return AppConfig(
        data_dir=tmp_path,
        db_path=tmp_path / "local_test.db",
        port=8080,
        tz="UTC",
        nvd_api_key="",
        auto_seed_kev=False,
        kev_poll_interval_minutes=15,
        nvd_poll_interval_minutes=30,
        rss_poll_interval_minutes=30,
        public_url="http://localhost:8080",
        log_level="warning",
        disable_scheduler=True,
        static_dir=static_dir,
        auth_mode="local",
        admin_password="",
        secret_key="test-secret-key-for-pytest",
    )


@pytest_asyncio.fixture
async def db(test_config: AppConfig) -> Database:
    database = Database(test_config.db_path)
    await database.init(test_config)
    return database


@pytest_asyncio.fixture
async def api_client(test_config: AppConfig):
    app = create_app(test_config)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver",
            headers={"X-Requested-With": "VulnPulse"},
        ) as client:
            yield client, app


@pytest_asyncio.fixture
async def local_api_client(local_test_config: AppConfig):
    app = create_app(local_test_config)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver",
            headers={"X-Requested-With": "VulnPulse"},
        ) as client:
            yield client, app
