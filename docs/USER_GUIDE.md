# VulnPulse User & Operator Guide

This guide walks IT and MSP security teams through day-to-day setup, triage, alerting, ConnectWise PSA ticketing, NinjaOne RMM exposure correlation, and multi-user management in **VulnPulse**.

---

## 1. First-Run Login & Seeding Existing KEVs

1. Open `http://localhost:8080` (or your reverse-proxy URL).
2. On first startup without `ADMIN_PASSWORD`, VulnPulse prints a one-time setup token in container logs:
   ```bash
   docker logs vulnpulse
   ```
3. Enter the setup token, choose your initial admin username and a strong password (12+ characters), and sign in.
4. **Seed Existing KEVs:** With `AUTO_SEED_KEV=true` (default), VulnPulse automatically records existing CISA Known Exploited Vulnerabilities as `seeded` without flooding chat or PSA channels. If `AUTO_SEED_KEV=false`, click **Seed Existing KEVs** on the **Dashboard** banner before enabling channels.
5. *(Recommended)* Add a free NIST `NVD_API_KEY` under **Settings -> General & Polling** (or `.env`) so NVD polling runs quickly during Patch Tuesday spikes.

---

## 2. Understanding the Triage Queue (`Open` vs. `Catalog`)

VulnPulse separates your actionable work queue from the full CVE firehose:

- **Open Queue (`open`):** Only vulnerabilities that matched a **Watchlist Rule**, met a **Trending** multi-source threshold, or have a linked **ConnectWise ticket** automatically appear here.
- **Full Catalog (`catalog`):** All other polled NVD/KEV entries are stored quietly in `catalog` so analysts aren't overwhelmed by unrelated software. You can still search the full catalog anytime using the **Full Catalog** filter on **Vulnerabilities** (or `⌘K` / `Ctrl+K` quick jump) and click **Track in Open Queue** on any specific CVE.
- **Triage States:**
  - `open` — Needs review or remediation
  - `acknowledged` — Being actively investigated/mitigated
  - `resolved` — Patched or remediated (automatically closes linked ConnectWise tickets if two-way sync is enabled)
  - `ignored` — Not applicable / accepted risk (optionally closes linked ConnectWise tickets with an internal note)
- **Baseline Historical Backlog:** Click **Baseline Older…** in **Vulnerabilities** to preview and bulk-archive older backlog items before a cutoff date (keeping active tickets and recent KEVs untouched).

---

## 3. Creating & Tuning Watchlist Rules (and Trending CVEs)

Go to **Watchlist Rules -> Add Rule** (or **Load Recommended Stack** for a starter set):

- **Vendor Keywords & Product Keywords:** Type keywords (or paste comma/newline-separated lists) into the tag-pill input. Keywords match across vendor, product, CPEs, title, and description.
- **Minimum CVSS Score:** Filter noise (for example, `9.0` for critical non-KEV items, or `0.0` with **KEV Only** enabled so all actively exploited CVEs for that vendor alert immediately).
- **Channel Routing:** Leave blank to notify all enabled chat/webhook/email channels, or pick specific channels (note: **ConnectWise PSA ticketing is opt-in per rule**, so broadcast rules never accidentally spam tickets).
- **Trending CVEs (`min_blog_sources`):** Create a rule with **Min Vendor Blog Sources** (e.g., `3` or `5`) and no vendor keyword restriction to automatically catch high-buzz zero-days cited across multiple independent security blogs.

---

## 4. Notification Channels & Delivery Failure Handling

Configure alert channels under **Notifications -> Add Channel**:

- **Microsoft Teams:** Paste a Teams Workflows Webhook URL (sends formatted Adaptive Cards).
- **Slack / Discord / Generic Webhook:** Standard webhook URL; Generic Webhooks support custom headers and HMAC-SHA256 signing (`X-VulnPulse-Timestamp` + `X-VulnPulse-Signature`).
- **Telegram:** Paste your `@BotFather` bot token and numeric Chat/Channel ID (`-100...` for groups/supergroups, or personal chat ID after messaging your bot `/start`), plus optional Forum Topic ID and silent delivery.
- **SMTP Email:** Supports `starttls`, `ssl`, or `none` (no auth on plaintext) with immediate or scheduled digest mode.

Use **Send Test Alert** on each card to verify delivery. If a live CVE delivery fails, a red indicator appears on **Dashboard** and **Notifications**:
- Open **Notifications -> Delivery Log**, filter by **Failed**, and click **Retry** once the downstream issue is fixed, or click **Dismiss** / **Dismiss All Failed** to clear acknowledged errors.

---

## 5. MSP Integrations: ConnectWise PSA & NinjaOne RMM

Open **Integrations** (Admin only):

### ConnectWise PSA
1. Turn on **ConnectWise PSA**, click into its settings card, enter your Site URL, Company ID, Public/Private Keys, and Client ID, then click **Test Connection**.
2. Pick your **SecOps Board**, **Default Priority**, **Type / Subtype / Item**, **Closed Status**, and optional **Acknowledged Status**.
3. Choose an **Auto-Create Ticket Policy** (`Manual Only`, `KEV Only`, `KEV or Trending`, or `All Matched`) plus a `max_tickets_per_poll` safety cap.
4. Customize the **Summary**, **Discussion**, and **Internal Note** templates (live preview included). `{actor}` inserts the technician's name on triage status notes.
5. Optionally enable **Append New Blog Mentions to Open Tickets** so additional vendor write-ups automatically post as internal notes on open CVEs until the ticket closes.
6. Select your **Client Company Type(s)** and click **Sync Companies** to pull active client companies for shared mapping.

### NinjaOne RMM & Shared Company Mapping
1. Turn on **NinjaOne RMM**, enter your Region Base URL (`https://app.ninjarmm.com`, `eu.ninjarmm.com`, etc.), OAuth2 **Client ID**, and **Client Secret**, then click **Test Connection** and **Sync Inventory Now**.
   - VulnPulse only stores aggregated organization device counts and `(publisher, software_name, version, device_count)` summaries — **no individual workstation names or PII**.
2. Open **Integrations -> Company Mapping** to match NinjaOne organizations to synced ConnectWise companies using read-only name suggestions (no silent auto-mapping) and mark your **Internal** MSP org(s).
3. Inside any CVE drawer, view **NinjaOne Exposure** (~affected devices per client) and click **Open Ticket** per client, or enable **Opt-In Per-Company Ticketing** in NinjaOne settings.

---

## 6. Team Accounts, RBAC Roles & User Profiles

VulnPulse includes built-in 3-tier Role-Based Access Control under **Settings -> Users & Roles** (Admin only):

| Role | What They Can Do |
|---|---|
| **Viewer** | Read-only access to Dashboard, Vulnerabilities, NinjaOne exposure, Vendor Blogs, Feeds, Watchlist Rules, Delivery Log, and personal **My Profile**. |
| **Analyst** | Everything in Viewer, plus CVE triage, Baseline Backlog, ConnectWise ticket Create/Link/Sync/Unlink, Alert Retry/Dismiss, Watchlist Rules, Feeds/Blogs, and manual Feed/KEV/NVD/PSA syncs. |
| **Admin** | Full access including Notification Channels, ConnectWise/NinjaOne integrations, Company Mapping, Settings, KEV seeding, Local Backups, Audit Logs, and Team Users. |

### Profile & Account Management (All Users)
Click your profile card in the **bottom-left sidebar** to:
- Open **Profile & Account** (`/profile`) to upload a PNG/JPEG/WebP profile photo, update your display name, change your password, and view/revoke your own active browser sessions.
- Jump directly to **Manage Users** *(Admins)* or **Sign Out**.

When an Admin creates an account or resets a password with **Require password change on first login** checked, that user is prompted to set their own 12+ character password before accessing the dashboard.

---

## 7. Backups, Audit Logs & Production Checklist

- **Local Backups (`Settings -> Local Backups`):** Schedules atomic WAL-safe `.zip` snapshots of `app.db`, custom vendor logos, and user avatars under `/data/backups/` (excluding `secret.key` for safety). Back up `VULNPULSE_SECRET_KEY` separately in your MSP password vault and replicate `/data/backups/` off-host.
- **Audit Logs (`Settings -> Audit Logs`):** Tracks logins, user lifecycle events, triage attribution, config changes, manual syncs, exports, and backup downloads, with CSV and JSON export.
- **Reverse Proxy Cutover:** Terminate HTTPS with Caddy/Nginx/Traefik/Cloudflare, set `BIND_ADDRESS=127.0.0.1`, `COOKIE_SECURE=true`, `ALLOWED_HOSTS`, `FORWARDED_ALLOW_IPS`, and `PUBLIC_URL=https://...` in `.env`. See [SECURITY.md](../SECURITY.md) for the full checklist.
