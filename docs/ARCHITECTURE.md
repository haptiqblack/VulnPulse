# VulnPulse Architecture

VulnPulse is designed as an ultra-lightweight, single-container threat intelligence, vulnerability triage, and MSP PSA/RMM integration platform with zero external runtime dependencies.

## 1. Repository Layout

```text
.
├── Dockerfile                  # 3-stage build (Node -> Python venv -> Slim non-root runtime)
├── docker-compose.yml          # Single-container deployment (256m memory cap, pids_limit 128, read-only rootfs)
├── docker-entrypoint.sh        # Uvicorn launcher (respects PORT, LOG_LEVEL, FORWARDED_ALLOW_IPS)
├── .env.example                # Runtime configuration template
├── backend/
│   ├── requirements.txt        # Minimal runtime deps (FastAPI, Uvicorn, httpx, aiosqlite, PyYAML, tzdata, cryptography)
│   ├── requirements-dev.txt    # Test dependencies (pytest, pytest-asyncio, respx)
│   ├── app/
│   │   ├── main.py             # FastAPI app, lifespan, GZip, security middleware, static SPA mount
│   │   ├── config.py           # Environment configuration
│   │   ├── database.py         # SQLite WAL engine, schema migration & seeding
│   │   ├── models.py           # Pydantic v2 schemas & AlertPayload/NotifyResult
│   │   ├── api/                # REST endpoints under /api/* (auth, users, vulnerabilities, watchlist, channels, feeds, companies, ninjaone, alerts, settings, admin, health)
│   │   ├── pollers/            # Pooled httpx client, CISA KEV, NVD v2.0, EPSS, RSS/Atom
│   │   ├── services/           # Watchlist matcher, alert dispatcher, scheduler, psa_sync, ninjaone, company_sync, blog_mentions, brand_icons, audit, backup
│   │   ├── notifiers/          # Plugin-style BaseNotifier + Teams, Slack, Discord, Telegram, Generic Webhook, ConnectWise PSA, SMTP Email
│   │   ├── security/           # Auth/RBAC middleware, rbac role guards, scrypt passwords, opaque sessions, magic-byte avatar storage
│   │   └── utils/              # Crypto (Fernet), net_guard (SSRF/IPv6 unwrapping), redact filter, XML RSS/Atom parser
│   └── tests/                  # Pytest unit, API, integration, and security test suite
└── frontend/
    ├── package.json            # Preact + Vite + Tailwind CSS v3
    ├── public/                 # Bundled SVG/PNG branding & integration icons
    └── src/                    # Frosted-glass Light/Dark SPA compiled into /app/static
```

## 2. Database Schema (`/data/app.db`)

SQLite is configured with `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;` on every connection so background polling writes never block concurrent UI reads.

- `vulnerabilities`: Unified store for NVD CVEs, CISA KEVs, FIRST EPSS scores, matched rule metadata, triage status (`catalog`, `open`, `acknowledged`, `resolved`, `ignored`), and attribution (`triaged_by`, `triaged_at`). Unmatched catalog CVEs remain in `catalog`; watchlist matches, trending CVEs, and linked PSA tickets promote entries to `open`.
- `watchlist_rules`: Custom vendor/product keyword rules, minimum CVSS threshold, KEV-only flag, and optional channel routing list.
- `alert_state`: Composite key `(cve_id, stage)` tracking `discovered`, `kev_upgraded`, `trending`, and `seeded` states to guarantee deduplication.
- `notification_channels`: Channel definitions with JSON config (secrets encrypted at rest via Fernet and masked on API reads).
- `alert_history`: Audit trail of dispatched, skipped, pending-digest, and failed notifications.
- `rss_feeds` & `rss_items`: Custom RSS/Atom and vendor blog feeds with conditional HTTP headers, custom icon support, and extracted CVE references.
- `psa_ticket_links`: Two-way mapping between CVEs (optionally scoped by `company_identifier`), notification channels, and ConnectWise PSA tickets (`ticket_id`, status, close-sync flags).
- `psa_ticket_blog_notes`: Tracks vendor blog articles already posted as internal notes onto open ConnectWise tickets to prevent duplicate comments.
- `cw_companies`: Synced ConnectWise companies (filtered by selected Company Types) for shared MSP company mapping.
- `ninjaone_orgs` & `ninjaone_software_agg`: Opt-in NinjaOne RMM organizations (`org_id`, device counts, `cw_company_identifier` / `cw_company_id` / `is_internal`) and aggregated installed software (`publisher`, `software_name`, `version`, `device_count`).
- `http_cache`: Conditional `ETag` / `Last-Modified` cache keyed by URL.
- `app_settings`: Encrypted secrets (`nvd_api_key`, `ninjaone_client_secret`, `admin_password_hash`), policies, sync timestamps/errors, and incremental watermarks (`nvd_last_mod_watermark`, `kev_seeded`, `catalog_status_migrated`).
- `users`: Local user accounts (`username` unique case-insensitive, `display_name`, `scrypt` `password_hash`, RBAC `role` in `viewer` | `analyst` | `admin`, `enabled`, `must_change_password`, `avatar_ext`, `avatar_version`, `last_login_at`). Legacy single-admin credentials in `app_settings` automatically migrate here on first startup.
- `sessions`: Server-side opaque session hashes (`SHA-256`) scoped by `user_id` and `username` with expiration and `last_seen_at` tracking.
- `audit_logs`: Structured audit trail of authentication events, user lifecycle events, rule/channel/integration changes, triage updates, manual syncs, exports, and backup downloads.

## 3. RBAC & Identity Resolution

1. **Three-Tier Role Model**:
   - **`viewer`**: Read-only visibility across Dashboard, Vulnerabilities, Vendor Blogs, Security Feeds, Watchlist Rules, Delivery Log, and personal **My Profile**. Channel configs are omitted on `GET /api/channels`.
   - **`analyst`**: All `viewer` permissions plus CVE triage (with `triaged_by` and `{actor}` attribution), ConnectWise ticket creation/sync/linking, alert retry/dismiss, Watchlist Rules, RSS/Vendor Blog feeds, and feed/KEV/NVD/PSA manual sync triggers.
   - **`admin`**: Full control over Notification Channels, ConnectWise PSA & NinjaOne RMM integrations, Shared Company Mapping, Settings, KEV seeding, Local Backups, Audit Log viewing/export, and Team User Management (`/api/users`, protected against self-demotion/self-deletion and last-admin lockout).
2. **SSO Reverse-Proxy Mode (`AUTH_MODE=none`)**: Requests run with `admin` role by default and optionally attribute `triaged_by` / `audit_logs.actor` from `TRUSTED_USER_HEADER` (e.g., `Remote-User`).

See [SECURITY.md](../SECURITY.md) for the security architecture, encryption at rest, SSRF guard, and CSP details.

## 4. Polling, Matching, Enrichment & Sync Flow

1. **Conditional Fetch**: Pollers share a pooled `httpx.AsyncClient` and persist `ETag` / `Last-Modified` headers in `http_cache` (or `rss_feeds`) so unchanged feeds short-circuit on `304 Not Modified`.
2. **Watchlist Matching & Catalog Promotion**: Each vulnerability is evaluated against enabled `watchlist_rules`. Matches cache in `vulnerabilities.matched_rules_json` and promote `catalog` CVEs to `open`.
3. **EPSS Enrichment**: Only CVEs matching active watchlist rules are batch-queried against FIRST EPSS (`?cve=...`) in chunks of 50 to minimize external traffic.
4. **Stage-Aware Deduplication**:
   - First match triggers stage `discovered`.
   - Subsequent polls suppress `discovered` duplicates.
   - If the CVE is later added to CISA KEV, `determine_alert_stage` returns `kev_upgraded` and fires a single upgrade alert.
   - Multi-source vendor blog mentions (`>= min_blog_sources`) compute `blog_source_count` and can trigger `trending` alerts and optional open-ticket notes.
   - `Seed Mode` marks existing KEVs as `seeded` + `kev_upgraded` in `alert_state` without sending notifications.
5. **PSA & RMM Sync**: Periodic scheduler jobs sync NinjaOne software/device aggregates, sync ConnectWise Company Type-filtered companies, and reconcile two-way ticket closures between `vulnerabilities` and `psa_ticket_links`.

## 5. Multi-Stage Docker Design

1. **Stage 1 (`node:22-alpine`)**: Compiles and minifies Preact + Tailwind CSS into static assets (`dist/`). Node is discarded afterward.
2. **Stage 2 (`python:3.13-slim`)**: Installs runtime wheels into `/opt/venv`, then strips `pip`, `setuptools`, `wheel`, `tests/`, and `__pycache__`.
3. **Stage 3 (`python:3.13-slim`)**: Copies `/opt/venv`, `backend/app`, and `/app/static`; runs as non-root `appuser` (1000:1000) with a Python stdlib `HEALTHCHECK` against `http://127.0.0.1:${PORT}/api/health`.

## 6. Writing a Custom Notifier Plugin

1. Create a module in `backend/app/notifiers/` subclassing `BaseNotifier` (`backend/app/notifiers/base.py`).
2. Define `channel_type`, `display_name`, `description`, and `config_fields` (which automatically renders the UI configuration form and masks `secret: True` fields).
3. Implement `async def send_alert(self, client, config, payload: AlertPayload) -> NotifyResult` and `async def send_test(self, client, config, public_url: str) -> NotifyResult`.
4. Register the notifier class in `backend/app/notifiers/__init__.py` inside `NOTIFIER_REGISTRY`.
