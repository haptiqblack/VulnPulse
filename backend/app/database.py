"""Async SQLite database wrapper using WAL mode and concurrent-safe pragmas."""

from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator

import aiosqlite

from app.config import AppConfig
from app.utils.crypto import SecretBox

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS vulnerabilities (
    cve_id TEXT PRIMARY KEY,
    title TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    product TEXT NOT NULL DEFAULT '',
    cpe_matches_json TEXT NOT NULL DEFAULT '[]',
    cvss_score REAL,
    cvss_vector TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'UNKNOWN',
    epss_score REAL,
    epss_percentile REAL,
    epss_updated_at TEXT,
    is_kev INTEGER NOT NULL DEFAULT 0,
    kev_date_added TEXT,
    kev_due_date TEXT,
    kev_required_action TEXT NOT NULL DEFAULT '',
    kev_known_ransomware TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'nvd',
    references_json TEXT NOT NULL DEFAULT '[]',
    published_at TEXT,
    last_modified_at TEXT,
    matched_rules_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'catalog',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vuln_kev ON vulnerabilities(is_kev);
CREATE INDEX IF NOT EXISTS idx_vuln_severity ON vulnerabilities(severity);
CREATE INDEX IF NOT EXISTS idx_vuln_status ON vulnerabilities(status);
CREATE INDEX IF NOT EXISTS idx_vuln_modified ON vulnerabilities(last_modified_at DESC);
CREATE INDEX IF NOT EXISTS idx_vuln_cvss ON vulnerabilities(cvss_score DESC);

CREATE TABLE IF NOT EXISTS watchlist_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    vendor_keyword TEXT NOT NULL DEFAULT '',
    product_keyword TEXT NOT NULL DEFAULT '',
    min_cvss REAL NOT NULL DEFAULT 0.0,
    kev_only INTEGER NOT NULL DEFAULT 0,
    min_blog_sources INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    channel_ids_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_state (
    cve_id TEXT NOT NULL,
    stage TEXT NOT NULL,
    first_alerted_at TEXT NOT NULL,
    last_alerted_at TEXT NOT NULL,
    PRIMARY KEY (cve_id, stage)
);

CREATE TABLE IF NOT EXISTS notification_channels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    channel_type TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_test_at TEXT,
    last_test_status TEXT,
    last_test_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT NOT NULL,
    stage TEXT NOT NULL,
    channel_id INTEGER,
    channel_name TEXT NOT NULL DEFAULT '',
    channel_type TEXT NOT NULL DEFAULT '',
    rule_names_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alert_hist_created ON alert_history(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alert_hist_cve ON alert_history(cve_id);

CREATE TABLE IF NOT EXISTS rss_feeds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    url TEXT NOT NULL UNIQUE,
    category TEXT NOT NULL DEFAULT 'Advisory',
    enabled INTEGER NOT NULL DEFAULT 1,
    notify_enabled INTEGER NOT NULL DEFAULT 0,
    notify_channel_ids_json TEXT NOT NULL DEFAULT '[]',
    notify_seeded INTEGER NOT NULL DEFAULT 0,
    keyword_filter TEXT NOT NULL DEFAULT '',
    etag TEXT,
    last_modified TEXT,
    last_polled_at TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rss_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_id INTEGER NOT NULL REFERENCES rss_feeds(id) ON DELETE CASCADE,
    guid TEXT NOT NULL,
    title TEXT NOT NULL,
    link TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    published_at TEXT,
    cve_ids_json TEXT NOT NULL DEFAULT '[]',
    notified_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(feed_id, guid)
);

CREATE INDEX IF NOT EXISTS idx_rss_items_pub ON rss_items(published_at DESC);

CREATE TABLE IF NOT EXISTS http_cache (
    url TEXT PRIMARY KEY,
    etag TEXT,
    last_modified TEXT,
    last_checked_at TEXT NOT NULL,
    last_status INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER,
    username TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    user_agent TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'viewer',
    enabled INTEGER NOT NULL DEFAULT 1,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    avatar_ext TEXT NOT NULL DEFAULT '',
    avatar_version TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS psa_ticket_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT NOT NULL,
    channel_id INTEGER NOT NULL,
    provider TEXT NOT NULL DEFAULT 'connectwise',
    company_identifier TEXT NOT NULL DEFAULT '',
    company_name TEXT NOT NULL DEFAULT '',
    ticket_id INTEGER NOT NULL,
    ticket_url TEXT NOT NULL DEFAULT '',
    remote_status TEXT NOT NULL DEFAULT '',
    remote_closed INTEGER NOT NULL DEFAULT 0,
    last_synced_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(cve_id, channel_id, company_identifier),
    FOREIGN KEY(channel_id) REFERENCES notification_channels(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_psa_links_cve ON psa_ticket_links(cve_id);
CREATE INDEX IF NOT EXISTS idx_psa_links_open ON psa_ticket_links(remote_closed, channel_id);

CREATE TABLE IF NOT EXISTS cw_companies (
    cw_company_id INTEGER PRIMARY KEY,
    channel_id INTEGER NOT NULL,
    identifier TEXT NOT NULL,
    name TEXT NOT NULL,
    status_name TEXT NOT NULL DEFAULT '',
    types_json TEXT NOT NULL DEFAULT '[]',
    deleted_flag INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(channel_id) REFERENCES notification_channels(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_cw_companies_ident ON cw_companies(identifier);
CREATE INDEX IF NOT EXISTS idx_cw_companies_name ON cw_companies(name);

CREATE TABLE IF NOT EXISTS ninjaone_orgs (
    org_id INTEGER PRIMARY KEY,
    org_name TEXT NOT NULL,
    device_count INTEGER NOT NULL DEFAULT 0,
    cw_company_id INTEGER,
    cw_company_identifier TEXT NOT NULL DEFAULT '',
    is_internal INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ninjaone_software_agg (
    org_id INTEGER NOT NULL,
    publisher TEXT NOT NULL DEFAULT '',
    software_name TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '',
    device_count INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (org_id, publisher, software_name, version),
    FOREIGN KEY(org_id) REFERENCES ninjaone_orgs(org_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ninja_sw_name ON ninjaone_software_agg(software_name);
CREATE INDEX IF NOT EXISTS idx_ninja_sw_pub ON ninjaone_software_agg(publisher);

CREATE TABLE IF NOT EXISTS psa_ticket_blog_notes (
    ticket_link_id INTEGER NOT NULL,
    rss_item_id INTEGER NOT NULL,
    posted_at TEXT NOT NULL,
    PRIMARY KEY (ticket_link_id, rss_item_id),
    FOREIGN KEY(ticket_link_id) REFERENCES psa_ticket_links(id) ON DELETE CASCADE,
    FOREIGN KEY(rss_item_id) REFERENCES rss_items(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'system',
    category TEXT NOT NULL DEFAULT 'system',
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_category ON audit_logs(category, created_at DESC);
"""

DEFAULT_RSS_FEEDS = [
    ("MSRC Security Update Guide", "https://api.msrc.microsoft.com/update-guide/rss", "Vendor"),
    ("CISA Cybersecurity Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml", "Government"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/", "News"),
]

DEFAULT_VENDOR_BLOGS = [
    ("Sophos Threat Research", "https://news.sophos.com/en-us/category/threat-research/feed/", "Vendor Blog", 1),
    ("Huntress Threat Blog", "https://www.huntress.com/blog/rss.xml", "Vendor Blog", 1),
    ("CrowdStrike Blog", "https://www.crowdstrike.com/en-us/blog/feed", "Vendor Blog", 1),
    ("FortiGuard Labs", "https://filestore.fortinet.com/fortiguard/rss/threatsignal.xml", "Vendor Blog", 1),
    ("Arctic Wolf Labs", "https://arcticwolf.com/resources/blog/feed/", "Vendor Blog", 1),
    ("Rapid7 Blog", "https://www.rapid7.com/blog/rss/", "Vendor Blog", 1),
    ("Cisco Talos", "https://blog.talosintelligence.com/rss/", "Vendor Blog", 1),
    ("SentinelOne Labs", "https://www.sentinelone.com/labs/feed/", "Vendor Blog", 1),
    ("Microsoft Security Blog", "https://www.microsoft.com/en-us/security/blog/feed/", "Vendor Blog", 1),
    ("Palo Alto Unit 42", "https://unit42.paloaltonetworks.com/feed/", "Vendor Blog", 1),
    ("SANS ISC", "https://isc.sans.edu/rssfeed_full.xml", "Vendor Blog", 1),
    ("WatchTowr Labs", "https://labs.watchtowr.com/rss/", "Vendor Blog", 1),
]

DEFAULT_ADDITIONAL_FEEDS = [
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", "News", 0),
]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class Database:
    """Thin async SQLite manager enforcing WAL mode on every connection."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.secret_box: SecretBox | None = None

    async def _configure_connection(self, conn: aiosqlite.Connection) -> aiosqlite.Connection:
        conn.row_factory = aiosqlite.Row
        await conn.execute("PRAGMA journal_mode=WAL;")
        await conn.execute("PRAGMA synchronous=NORMAL;")
        await conn.execute("PRAGMA busy_timeout=5000;")
        await conn.execute("PRAGMA foreign_keys=ON;")
        await conn.execute("PRAGMA temp_store=MEMORY;")
        return conn

    @asynccontextmanager
    async def connect(self) -> AsyncIterator[aiosqlite.Connection]:
        conn = await aiosqlite.connect(str(self.db_path))
        try:
            await self._configure_connection(conn)
            yield conn
        finally:
            await conn.close()

    async def init(self, config: AppConfig) -> None:
        from app.notifiers import encrypt_channel_config

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.secret_box = SecretBox.from_config(config, config.data_dir)
        now = utc_now_iso()
        async with self.connect() as conn:
            await conn.executescript(SCHEMA_SQL)

            # Idempotent schema migrations for existing SQLite databases
            feed_cols_cur = await conn.execute("PRAGMA table_info(rss_feeds)")
            feed_cols = {r["name"] for r in await feed_cols_cur.fetchall()}
            for col_name, col_def in (
                ("notify_enabled", "INTEGER NOT NULL DEFAULT 0"),
                ("notify_channel_ids_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("notify_seeded", "INTEGER NOT NULL DEFAULT 0"),
                ("keyword_filter", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col_name not in feed_cols:
                    await conn.execute(f"ALTER TABLE rss_feeds ADD COLUMN {col_name} {col_def}")

            item_cols_cur = await conn.execute("PRAGMA table_info(rss_items)")
            item_cols = {r["name"] for r in await item_cols_cur.fetchall()}
            if "notified_at" not in item_cols:
                await conn.execute("ALTER TABLE rss_items ADD COLUMN notified_at TEXT")

            rule_cols_cur = await conn.execute("PRAGMA table_info(watchlist_rules)")
            rule_cols = {r["name"] for r in await rule_cols_cur.fetchall()}
            if "min_blog_sources" not in rule_cols:
                await conn.execute("ALTER TABLE watchlist_rules ADD COLUMN min_blog_sources INTEGER NOT NULL DEFAULT 0")

            nj_org_cols_cur = await conn.execute("PRAGMA table_info(ninjaone_orgs)")
            nj_org_cols = {r["name"] for r in await nj_org_cols_cur.fetchall()}
            if "cw_company_id" not in nj_org_cols:
                await conn.execute("ALTER TABLE ninjaone_orgs ADD COLUMN cw_company_id INTEGER")

            sess_cols_cur = await conn.execute("PRAGMA table_info(sessions)")
            sess_cols = {r["name"] for r in await sess_cols_cur.fetchall()}
            if "user_id" not in sess_cols:
                await conn.execute("ALTER TABLE sessions ADD COLUMN user_id INTEGER")

            vuln_cols_cur = await conn.execute("PRAGMA table_info(vulnerabilities)")
            vuln_cols = {r["name"] for r in await vuln_cols_cur.fetchall()}
            if "triaged_by" not in vuln_cols:
                await conn.execute("ALTER TABLE vulnerabilities ADD COLUMN triaged_by TEXT NOT NULL DEFAULT ''")
            if "triaged_at" not in vuln_cols:
                await conn.execute("ALTER TABLE vulnerabilities ADD COLUMN triaged_at TEXT")

            # Migrate psa_ticket_links to multi-company UNIQUE(cve_id, channel_id, company_identifier)
            psa_cols_cur = await conn.execute("PRAGMA table_info(psa_ticket_links)")
            psa_cols = {r["name"] for r in await psa_cols_cur.fetchall()}
            if "company_identifier" not in psa_cols:
                await conn.commit()
                await conn.execute("PRAGMA foreign_keys = OFF;")
                await conn.executescript(
                    """
                    CREATE TABLE psa_ticket_links_new (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        cve_id TEXT NOT NULL,
                        channel_id INTEGER NOT NULL,
                        provider TEXT NOT NULL DEFAULT 'connectwise',
                        company_identifier TEXT NOT NULL DEFAULT '',
                        company_name TEXT NOT NULL DEFAULT '',
                        ticket_id INTEGER NOT NULL,
                        ticket_url TEXT NOT NULL DEFAULT '',
                        remote_status TEXT NOT NULL DEFAULT '',
                        remote_closed INTEGER NOT NULL DEFAULT 0,
                        last_synced_at TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        UNIQUE(cve_id, channel_id, company_identifier),
                        FOREIGN KEY(channel_id) REFERENCES notification_channels(id) ON DELETE CASCADE
                    );
                    INSERT INTO psa_ticket_links_new (
                        id, cve_id, channel_id, provider, company_identifier, company_name,
                        ticket_id, ticket_url, remote_status, remote_closed, last_synced_at, created_at
                    )
                    SELECT id, cve_id, channel_id, provider, '', '',
                           ticket_id, ticket_url, remote_status, remote_closed, last_synced_at, created_at
                    FROM psa_ticket_links;
                    DROP TABLE psa_ticket_links;
                    ALTER TABLE psa_ticket_links_new RENAME TO psa_ticket_links;
                    CREATE INDEX IF NOT EXISTS idx_psa_links_cve ON psa_ticket_links(cve_id);
                    CREATE INDEX IF NOT EXISTS idx_psa_links_open ON psa_ticket_links(remote_closed, channel_id);
                    """
                )
                await conn.execute("PRAGMA foreign_keys = ON;")

            defaults = {
                "kev_poll_interval_minutes": str(config.kev_poll_interval_minutes),
                "nvd_poll_interval_minutes": str(config.nvd_poll_interval_minutes),
                "rss_poll_interval_minutes": str(config.rss_poll_interval_minutes),
                "nvd_api_key": self.secret_box.encrypt(config.nvd_api_key) if config.nvd_api_key else "",
                "auto_seed_on_first_run": "true" if config.auto_seed_kev else "false",
                "kev_seeded": "false",
                "kev_seeded_at": "",
                "kev_seeded_count": "0",
                "nvd_last_mod_watermark": "",
                "retention_days": "180",
                "public_url": config.public_url,
                "smtp_digest_enabled": "false",
                "smtp_digest_interval_minutes": "60",
                "vendor_blogs_seeded": "false",
                "ninjaone_enabled": "false",
                "ninjaone_base_url": "https://app.ninjarmm.com",
                "ninjaone_client_id": "",
                "ninjaone_client_secret": "",
                "ninjaone_sync_interval_minutes": "240",
                "ninjaone_per_company_tickets": "false",
                "ninjaone_max_company_tickets_per_cve": "10",
                "ninjaone_fallback_to_internal": "true",
                "ninjaone_last_sync_at": "",
                "ninjaone_last_error": "",
            }
            for key, value in defaults.items():
                await conn.execute(
                    "INSERT OR IGNORE INTO app_settings (key, value) VALUES (?, ?)",
                    (key, value),
                )

            cursor = await conn.execute("SELECT COUNT(*) FROM rss_feeds")
            row = await cursor.fetchone()
            if row and row[0] == 0:
                for name, url, category in DEFAULT_RSS_FEEDS:
                    await conn.execute(
                        """
                        INSERT INTO rss_feeds (name, url, category, enabled, created_at)
                        VALUES (?, ?, ?, 1, ?)
                        """,
                        (name, url, category, now),
                    )

            vb_cur = await conn.execute(
                "SELECT value FROM app_settings WHERE key = 'vendor_blogs_seeded'"
            )
            vb_row = await vb_cur.fetchone()
            if not vb_row or vb_row["value"].lower() != "true":
                for name, url, category, notify_enabled in DEFAULT_VENDOR_BLOGS:
                    await conn.execute(
                        """
                        INSERT OR IGNORE INTO rss_feeds (
                            name, url, category, enabled, notify_enabled, created_at
                        ) VALUES (?, ?, ?, 1, ?, ?)
                        """,
                        (name, url, category, notify_enabled, now),
                    )
                await conn.execute(
                    """
                    INSERT INTO app_settings (key, value) VALUES ('vendor_blogs_seeded', 'true')
                    ON CONFLICT(key) DO UPDATE SET value = 'true'
                    """
                )

            vb2_cur = await conn.execute(
                "SELECT value FROM app_settings WHERE key = 'vendor_blogs_v2_seeded'"
            )
            vb2_row = await vb2_cur.fetchone()
            if not vb2_row or vb2_row["value"].lower() != "true":
                for name, url, category, notify_enabled in (*DEFAULT_VENDOR_BLOGS, *DEFAULT_ADDITIONAL_FEEDS):
                    await conn.execute(
                        """
                        INSERT OR IGNORE INTO rss_feeds (
                            name, url, category, enabled, notify_enabled, created_at
                        ) VALUES (?, ?, ?, 1, ?, ?)
                        """,
                        (name, url, category, notify_enabled, now),
                    )
                await conn.execute(
                    """
                    INSERT INTO app_settings (key, value) VALUES ('vendor_blogs_v2_seeded', 'true')
                    ON CONFLICT(key) DO UPDATE SET value = 'true'
                    """
                )

            cat_cur = await conn.execute(
                "SELECT value FROM app_settings WHERE key = 'catalog_status_migrated'"
            )
            cat_row = await cat_cur.fetchone()
            if not cat_row or cat_row["value"].lower() != "true":
                await conn.execute(
                    """
                    UPDATE vulnerabilities
                    SET status = 'catalog'
                    WHERE status = 'open'
                      AND matched_rules_json = '[]'
                      AND NOT EXISTS (
                          SELECT 1 FROM psa_ticket_links p WHERE p.cve_id = vulnerabilities.cve_id
                      )
                    """
                )
                await conn.execute(
                    """
                    INSERT INTO app_settings (key, value) VALUES ('catalog_status_migrated', 'true')
                    ON CONFLICT(key) DO UPDATE SET value = 'true'
                    """
                )

            # Encrypt any legacy plaintext nvd_api_key and ninjaone_client_secret
            for sec_key in ("nvd_api_key", "ninjaone_client_secret"):
                sec_cur = await conn.execute("SELECT value FROM app_settings WHERE key = ?", (sec_key,))
                sec_row = await sec_cur.fetchone()
                if sec_row and sec_row["value"] and not SecretBox.is_encrypted(sec_row["value"]):
                    await conn.execute(
                        "UPDATE app_settings SET value = ? WHERE key = ?",
                        (self.secret_box.encrypt(sec_row["value"]), sec_key),
                    )

            # Encrypt any legacy plaintext secrets in notification_channels
            ch_cur = await conn.execute("SELECT id, channel_type, config_json FROM notification_channels")
            for ch_row in await ch_cur.fetchall():
                raw_cfg = parse_json_dict(ch_row["config_json"])
                enc_cfg = encrypt_channel_config(self.secret_box, ch_row["channel_type"], raw_cfg)
                enc_json = json.dumps(enc_cfg)
                if enc_json != ch_row["config_json"]:
                    await conn.execute(
                        "UPDATE notification_channels SET config_json = ? WHERE id = ?",
                        (enc_json, ch_row["id"]),
                    )

            # Zero-downtime migration of legacy single-admin credentials into users table
            u_cnt_cur = await conn.execute("SELECT COUNT(*) FROM users")
            u_cnt_row = await u_cnt_cur.fetchone()
            if (u_cnt_row[0] if u_cnt_row else 0) == 0:
                legacy_hash_cur = await conn.execute("SELECT value FROM app_settings WHERE key = 'admin_password_hash'")
                legacy_hash_row = await legacy_hash_cur.fetchone()
                if legacy_hash_row and (legacy_hash_row["value"] or "").strip():
                    legacy_user_cur = await conn.execute("SELECT value FROM app_settings WHERE key = 'admin_username'")
                    legacy_user_row = await legacy_user_cur.fetchone()
                    legacy_username = (
                        (legacy_user_row["value"] if legacy_user_row else "") or config.admin_username or "admin"
                    ).strip()
                    ins_u = await conn.execute(
                        """
                        INSERT INTO users (
                            username, display_name, password_hash, role, enabled,
                            must_change_password, created_at, updated_at
                        ) VALUES (?, ?, ?, 'admin', 1, 0, ?, ?)
                        """,
                        (legacy_username, legacy_username, legacy_hash_row["value"], now, now),
                    )
                    migrated_id = int(ins_u.lastrowid)
                    await conn.execute(
                        "UPDATE sessions SET user_id = ? WHERE user_id IS NULL AND lower(username) = lower(?)",
                        (migrated_id, legacy_username),
                    )

            # Prune expired sessions
            await conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
            await conn.commit()

        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    async def get_setting(self, key: str, default: str = "") -> str:
        async with self.connect() as conn:
            cursor = await conn.execute("SELECT value FROM app_settings WHERE key = ?", (key,))
            row = await cursor.fetchone()
            return row["value"] if row else default

    async def set_setting(self, key: str, value: str) -> None:
        async with self.connect() as conn:
            await conn.execute(
                """
                INSERT INTO app_settings (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (key, str(value)),
            )
            await conn.commit()

    async def get_all_settings(self) -> dict[str, str]:
        async with self.connect() as conn:
            cursor = await conn.execute("SELECT key, value FROM app_settings")
            rows = await cursor.fetchall()
            return {row["key"]: row["value"] for row in rows}

    async def get_secret_setting(self, key: str, default: str = "") -> str:
        raw = await self.get_setting(key, "")
        if not raw:
            return default
        if self.secret_box:
            return self.secret_box.decrypt(raw) or default
        return raw

    async def set_secret_setting(self, key: str, value: str) -> None:
        cleaned = str(value or "").strip()
        if not cleaned:
            await self.set_setting(key, "")
        elif self.secret_box:
            await self.set_setting(key, self.secret_box.encrypt(cleaned))
        else:
            await self.set_setting(key, cleaned)

    async def get_health_metrics(self) -> dict[str, Any]:
        async with self.connect() as conn:
            cursor = await conn.execute("PRAGMA journal_mode;")
            mode_row = await cursor.fetchone()
            wal_mode = bool(mode_row and str(mode_row[0]).lower() == "wal")

        size_bytes = 0
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{self.db_path}{suffix}")
            if p.exists():
                size_bytes += p.stat().st_size

        return {
            "db_wal_mode": wal_mode,
            "db_size_bytes": size_bytes,
        }


def parse_json_list(raw: str | None) -> list[Any]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else []
    except (json.JSONDecodeError, TypeError):
        return []


def parse_json_dict(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except (json.JSONDecodeError, TypeError):
        return {}


def get_memory_rss_mb() -> float:
    """Read current process RSS in MB on Linux (/proc/self/status) or fallback 0."""
    status_path = Path("/proc/self/status")
    if status_path.exists():
        try:
            for line in status_path.read_text(encoding="utf-8").splitlines():
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        kb = float(parts[1])
                        return round(kb / 1024.0, 2)
        except OSError:
            pass
    try:
        import resource

        usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        divisor = 1024.0 * 1024.0 if os.uname().sysname == "Darwin" else 1024.0
        return round(usage / divisor, 2)
    except Exception:
        return 0.0
