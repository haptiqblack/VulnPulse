<p align="center">
  <img src="frontend/public/logo.svg" alt="VulnPulse Logo" width="220" />
</p>

# VulnPulse

A **lightweight, fast, single-container** self-hosted threat intelligence, vulnerability triage, and PSA/RMM alerting platform built for IT and MSP security teams.

VulnPulse continuously monitors **CISA Known Exploited Vulnerabilities (KEV)**, **NVD CVE API v2.0**, **FIRST EPSS**, and **Security / Vendor Blog RSS & Atom feeds**, filters noise into a watchlist-scoped triage queue, tracks multi-source **Trending CVEs**, optionally correlates affected client devices in **NinjaOne RMM**, and dispatches deduplicated alerts and two-way synced tickets to **ConnectWise PSA**, **Microsoft Teams, Slack, Discord, Telegram, Generic Webhooks, and SMTP Email**.

---

## Key Highlights

- **Single-Container & Zero External Dependencies:** FastAPI + Uvicorn + SQLite (WAL mode) + static Preact/Tailwind UI compiled in one container — no Redis, no PostgreSQL, and no Node.js in production.
- **Minimal Footprint:** Multi-stage Docker build targeting **< 150 MB** image size and **< 100 MB** idle RAM, with a `256m` memory cap, `pids_limit: 128`, read-only root filesystem, and dropped capabilities in Compose.
- **Conditional HTTP Caching:** Pooled `httpx` connections with `ETag` / `If-Modified-Since` caching (`304 Not Modified`) skip unchanged feeds in milliseconds.
- **Watchlist-Scoped Open Queue & Historical Baseline:** Unmatched catalog CVEs remain in `catalog` while matched rules, trending CVEs, and PSA-ticketed CVEs auto-promote into the actionable `open` queue. Use **Baseline Older…** in the UI to bulk-ignore historical backlog by cutoff date or KEV-only filter.
- **Matched-Only EPSS Enrichment & Trending CVEs:** Queries FIRST EPSS scores in batches only for active matches, and highlights CVEs gaining multi-source attention across vendor blogs (`min_blog_sources`, configurable for optional auto-alerting/ticketing).
- **MSP Integrations (`Integrations` View):**
  - **ConnectWise PSA:** Two-way status sync, customizable ticket policies (KEV-only, minimum severity/CVSS, trending bypass), editable summary/discussion/internal-note templates, Type/Subtype/Item selection, manual ticket linking, automatic open-ticket internal notes for newly discovered blog coverage, and ConnectWise Company Type-filtered company sync.
  - **NinjaOne RMM & Shared Company Mapping:** Opt-in OAuth2 inventory sync (organizations, device counts, aggregated software inventory), per-client CVE exposure inspection, a shared **ConnectWise ↔ NinjaOne** mapping panel with recommendation-only suggestions (no silent auto-mapping), and opt-in per-company ticket creation with internal-company fallback.
- **Multi-User RBAC & Per-User Attribution:** Built-in 3-tier role-based access control (`admin`, `analyst`, `viewer`), per-user CVE triage (`triaged_by`), ConnectWise ticket note attribution (`{actor}`), forced temporary-password rotation on first login, self-service **My Profile** (display name, PNG/JPEG/WebP avatar upload, password & active sessions), and optional `TRUSTED_USER_HEADER` attribution behind an SSO reverse proxy.
- **First-Run Seed Mode & Stage-Aware Deduplication:** Automatically seeds existing CISA KEVs silently on initial boot (`AUTO_SEED_KEV=true`), alerts once on `discovered`, and only re-alerts on escalation to CISA KEV (`kev_upgraded`).
- **Modern Minimalist UI:** Frosted-glass Light/Dark theme with animated canvas backdrop, persisted route state, global `⌘K` / `Ctrl+K` command search, dashboard volume trends, severity breakdown, live 6-source **Data Freshness** strip with manual triggers, delivery failure alarms with one-click **Retry** / **Dismiss**, `<ConfirmModal>` destructive-action guards, searchable **Audit Logs** (CSV/JSON export), and scheduled/manual WAL-safe local `.zip` **Backups**.

---

## Quick Start (Docker Compose)

1. Clone the repository and prepare your environment file:
   ```bash
   git clone https://github.com/haptiqblack/VulnPulse.git
   cd VulnPulse
   cp .env.example .env
   mkdir -p data
   ```

2. Review `.env` — set `VULNPULSE_SECRET_KEY` (e.g. `openssl rand -base64 32`) and optionally add an `NVD_API_KEY` for higher NVD API v2.0 rate limits.

3. Build and start the container:
   ```bash
   docker compose up -d
   ```

4. Retrieve your one-time first-run setup token from the logs:
   ```bash
   docker logs vulnpulse
   ```

5. Open **http://localhost:8080** in your browser and create your admin account using the setup token (or pre-configure `ADMIN_PASSWORD` in `.env`).

---

## Unraid / NAS Deployment

The container image runs as non-root `appuser` (`1000:1000`) by default. When deploying on Unraid (`nobody:users` = `99:100`) or custom NAS UIDs/GIDs:

- **Docker Compose:** `docker-compose.yml` sets `user: "${PUID:-1000}:${PGID:-1000}"` automatically from `.env`.
- **Unraid Template / `docker run`:** Pass Extra Parameters `--user 99:100` (environment variables alone do not remap the container UID when `appuser` is active by default), map port `8080`, and mount `/mnt/user/appdata/vulnpulse:/data`.
- **Permissions & Environment:**
  - Ensure `/mnt/user/appdata/vulnpulse` is owned by `99:100` (`nobody:users`) on the host.
  - Recommended env vars: `TZ=America/New_York` (your IANA timezone), `AUTO_SEED_KEV=true`, `PUBLIC_URL=http://<your-unraid-ip>:8080`.

---

## First-Run Seed Mode & Baseline Backlog

- **Auto Seed (`AUTO_SEED_KEV=true`):** Right after first boot, VulnPulse fetches the CISA KEV catalog and records existing entries as `seeded` in `alert_state` without sending notifications. You can also run this manually from the **Dashboard** banner or **Settings -> Seed Existing KEVs Silently**.
- **Watchlist Queue (`open`) vs. Full Catalog (`catalog`):** Unmatched catalog entries are stored under `catalog` so your **Open Queue** stays focused on matched software, trending CVEs, and linked PSA tickets.
- **Baseline Historical Backlog:** In **Vulnerabilities -> Baseline Older…**, you can preview and bulk-transition older open entries to `ignored` (with optional KEV-only exclusion) so you start triage cleanly from a known cutoff date.

---

## Watchlist Rules & Trending CVEs

Each rule supports:
- **Vendor Keywords** & **Product Keywords** (tag-pill input supporting comma/newline paste, matched across vendor, product, CPEs, title, and description)
- **Minimum CVSS Score** (`0.0` – `10.0`)
- **KEV-Only Toggle**
- **Per-Rule Channel Routing** (or leave empty to route to all enabled channels)

Rules can be exported or imported in **JSON** or **YAML** directly from **Watchlist Rules** or via `/api/watchlist/export` and `/api/watchlist/import`.

Under **Settings -> Trending & Escalation**, set `min_blog_sources` to highlight CVEs covered across multiple independent vendor blogs and optionally promote/alert on trending CVEs even if they do not match an explicit vendor keyword rule.

---

## Integrations & Notification Channels

### MSP Integrations (`Integrations` View)
- **ConnectWise PSA:**
  - Dedicated configuration drawer with **Test Connection**, board/status/priority/type/subtype/item pickers, and configurable **Ticket Policy** (KEV-only, severity/CVSS thresholds, trending opt-in).
  - Editable ticket **Summary**, **Discussion Description**, and **Internal Note** templates with placeholder support (`{cve_id}`, `{cvss}`, `{vendor}`, `{product}`, `{matched_rules}`, `{affected_summary}`, etc.).
  - **Two-Way Ticket Sync** (with optional closing internal note), **Manual Ticket Linking** inside the CVE drawer, and optional automatic internal-note updates when new vendor blog articles cite an open ticketed CVE.
  - **Company Sync** filtered by selected **ConnectWise Company Type(s)**.
- **NinjaOne RMM (Opt-In):**
  - Connects via OAuth2 client credentials (`base_url`, `client_id`, `client_secret`) to sync organizations, managed device counts, and aggregated installed software (`publisher`, `software_name`, `version`) without storing per-endpoint PII.
  - Cross-references matched CVEs against managed client environments in the CVE detail drawer and optionally creates **per-company ConnectWise tickets** using the shared **Company Mapping** table (with explicit recommendation hints — never silent auto-mapping — and fallback to your designated internal company).

### Notification Channels (`BaseNotifier`)
Built-in plugin notifiers (each includes a **Send Test Alert** button in the UI):

| Channel Type | Description |
|---|---|
| `teams` | Microsoft Teams Workflows Webhook (Adaptive Card v1.4) |
| `slack` | Slack Incoming Webhook (Block Kit) |
| `discord` | Discord Webhook (Rich Embed) |
| `telegram` | Telegram Bot API (HTML messages with optional Supergroup Topic ID & silent mode) |
| `webhook` | Generic JSON POST with optional `X-VulnPulse-Timestamp` + `X-VulnPulse-Signature` HMAC-SHA256 |
| `smtp` | Email via SMTP (`starttls` / `ssl` / `none`) with `immediate` or `digest` delivery |

See [docs/USER_GUIDE.md](docs/USER_GUIDE.md) for the step-by-step operator handbook, [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for architecture & plugin instructions, and [SECURITY.md](SECURITY.md) for webhook signature verification and production hardening.

---

## Vendor Blogs, Audit Logs & Backups

- **Vendor Blogs & Security Feeds:** Pre-seeds security feeds and vendor blogs (including Sophos, Huntress, CrowdStrike, and additional security advisories), silently seeding initial posts on first poll and alerting on new posts. Official site icons are discovered safely (PNG/ICO/JPEG/WebP verified by magic bytes — never SVG) and cached under `/data/icons/cache/`. Custom vendor logos can be uploaded directly from the **Feeds** UI (saved under `/data/icons/custom/`).
- **Audit Logs & Backups (`Settings` View):** Inspect security/configuration events with filtering and CSV/JSON export, and trigger or schedule local WAL-safe `.zip` backups stored under `/data/backups/`.

---

## Security & Hardening

VulnPulse ships secure by default with:
- Built-in multi-user RBAC (`admin`, `analyst`, `viewer`) with `scrypt` password hashes, `HttpOnly; SameSite=Strict` per-user opaque sessions, live `enabled` checks, forced password rotation, IP rate limiting on login/setup, or `AUTH_MODE=none` + `TRUSTED_USER_HEADER` behind an SSO reverse proxy
- Fernet encryption at rest for all channel secrets, NinjaOne OAuth2 `client_secret`, and `NVD_API_KEY` (`VULNPULSE_SECRET_KEY` or auto-generated `0600` `/data/secret.key`)
- Secret re-entry protection whenever channel/integration destinations or credentials hostnames change
- Strict outbound SSRF protection (blocking loopback, link-local/cloud metadata, multicast, CGNAT, IPv6 transition/embedded addresses, and private LAN targets by default; RSS feeds and icon discovery enforce public-only destinations even if `ALLOW_PRIVATE_TARGETS=true`)
- Strict CSP (`script-src 'self'`), CSRF origin/`X-Requested-With` checks, chunked 2 MB body cap, YAML import bounds, CSV formula neutralization, log secret redaction, read-only root filesystem, `noexec` `/tmp` tmpfs, and `pids_limit: 128`

See [SECURITY.md](SECURITY.md) for the full threat model and reverse-proxy checklist.

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `TZ` | `UTC` | Container timezone |
| `PUID` / `PGID` | `1000` / `1000` | Runtime user/group IDs (passed via Compose `user:`) |
| `BIND_ADDRESS` / `PORT` | `0.0.0.0` / `8080` | Host bind address and listen port |
| `DATA_DIR` | `/data` | Directory storing SQLite `app.db`, `secret.key`, backups, and icons |
| `AUTH_MODE` | `local` | `local` for built-in multi-user RBAC, `none` for external SSO proxy |
| `TRUSTED_USER_HEADER` | *(empty)* | Optional proxy header (e.g. `Remote-User`) for audit attribution when `AUTH_MODE=none` |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | `admin` / *(empty)* | Initial admin credentials (uses one-time setup token if password omitted) |
| `VULNPULSE_SECRET_KEY` | *(empty)* | Encryption key for stored secrets (generates `/data/secret.key` if empty) |
| `ALLOWED_HOSTS` | `*` | Comma-separated allowed `Host` header values |
| `ALLOW_PRIVATE_TARGETS` | `false` | Opt-in to allow RFC1918/ULA LAN outbound targets for channels/PSA |
| `COOKIE_SECURE` | `auto` | `true`, `false`, or `auto` (based on request scheme) |
| `SESSION_TTL_HOURS` | `168` | Session cookie/database lifetime in hours |
| `FORWARDED_ALLOW_IPS` | `127.0.0.1` | Trusted reverse proxy IP(s) for forwarded headers |
| `ENABLE_API_DOCS` | `false` | Expose `/docs`, `/redoc`, and `/openapi.json` (still auth-protected) |
| `NVD_API_KEY` | *(empty)* | Optional NIST NVD API v2.0 key |
| `AUTO_SEED_KEV` | `true` | Silently seed existing KEVs on first run |
| `KEV_POLL_INTERVAL_MINUTES` | `15` | CISA KEV polling interval |
| `NVD_POLL_INTERVAL_MINUTES` | `30` | NVD CVE incremental polling interval |
| `RSS_POLL_INTERVAL_MINUTES` | `30` | Custom RSS/Atom polling interval |
| `PUBLIC_URL` | `http://localhost:8080` | Base URL (`http`/`https`) used inside alert links |
| `LOG_LEVEL` | `info` | Uvicorn log level |

---

## Running Tests (Docker)

Run the full backend unit and API test suite without needing local Python:

```bash
docker run --rm -v "${PWD}/backend:/app" -w /app python:3.13-slim \
  sh -c "pip install --no-cache-dir -r requirements-dev.txt && pytest -v"
```

---

## Documentation

- [User & Operator Guide](docs/USER_GUIDE.md) — First-run setup, triage queue vs. catalog, Watchlist rules, notification channels, ConnectWise PSA, NinjaOne RMM, and team RBAC
- [Architecture & Plugin Guide](docs/ARCHITECTURE.md) — Single-container layout, SQLite schema, polling/sync pipeline, and custom `BaseNotifier` plugins
- [Security Policy & Hardening](SECURITY.md) — Threat model, RBAC controls, SSRF protection, webhook HMAC verification, and reverse-proxy checklist

---

## Third-Party Trademarks

Product names, logos, and icons bundled in `frontend/public/integrations/` (including ConnectWise and NinjaOne trademarks) belong to their respective owners and are used solely to visually identify supported third-party integrations within the UI.

---

## License

MIT License — see [LICENSE](LICENSE).
