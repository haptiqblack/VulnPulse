# Security Policy & Hardening Guide

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in VulnPulse, please **do not open a public GitHub issue**. Instead, report it privately via GitHub Security Advisories (or directly to the repository maintainers) with:
- A clear description of the issue and affected endpoint/component
- Steps to reproduce or a minimal proof of concept
- Any suggested remediation

We aim to acknowledge reports within 48 hours and release fixes promptly.

---

## Threat Model & Implemented Controls

VulnPulse runs inside a single container on a trusted LAN or behind a reverse proxy, fetches untrusted external feeds (CISA KEV, NVD, EPSS, RSS/Atom, vendor icons), and holds sensitive outbound credentials (Teams/Slack/Discord/Telegram webhooks, ConnectWise API keys, NinjaOne OAuth2 credentials, SMTP passwords, NVD API keys).

Implemented controls include:
1. **Authentication, RBAC, Setup & Sessions (`AUTH_MODE=local`):**
   - First-run admin setup requires a cryptographically random one-time setup token printed to container logs (or `ADMIN_PASSWORD` env var, with startup warnings on weak defaults) and enforces per-IP rate limiting on both `/api/auth/login` and `/api/auth/setup` with bounded in-memory bucket eviction.
   - Passwords are hashed with `scrypt` ($N=2^{14}, r=8, p=1$); sessions use per-user opaque SHA-256-hashed `HttpOnly; SameSite=Strict` cookies (with matching cookie attributes on logout cleanup); and unauthenticated `/api/auth/status` reveals only `auth_mode`, `authenticated`, `username` (empty), `secrets_encrypted`, and `setup_required`.
   - Three-tier RBAC (`viewer`, `analyst`, `admin`) checks `users.enabled = 1` on every request, enforces `must_change_password` before API access when temporary passwords are set, blocks self-demotion/self-deletion and last-admin lockout, and redacts channel `config` from non-admin `GET /api/channels` responses.
   - When `AUTH_MODE=none`, optional `TRUSTED_USER_HEADER` attributes actions in `audit_logs` and `vulnerabilities.triaged_by` when placed behind an authenticating SSO reverse proxy.
2. **CSRF & Host Protection:** All unsafe API requests (`POST`/`PUT`/`PATCH`/`DELETE`) require `X-Requested-With: VulnPulse` and verify `Origin` matches `Host`, protecting against cross-site and DNS-rebinding attacks in both `local` and `none` auth modes. Optional `TrustedHostMiddleware` via `ALLOWED_HOSTS`.
3. **Secrets Encryption at Rest & Re-Entry Protection:**
   - Notification channel secrets, `nvd_api_key`, and NinjaOne OAuth2 `client_secret` are encrypted in SQLite using Fernet (`cryptography`) keyed from `VULNPULSE_SECRET_KEY` (or an auto-generated `0600` `/data/secret.key`).
   - Changing a channel's destination (`webhook_url`, `site_url`, `host`/`port`/`security`) or NinjaOne's `base_url` / `client_id` requires re-entering masked secrets (`400`) so saved credentials cannot be redirected to an attacker-controlled endpoint.
   - NinjaOne upstream connection test errors return sanitized error messages (`502`) rather than raw upstream payloads.
4. **SSRF, DNS & Redirect Guard:**
   - All outbound HTTP/HTTPS requests and SMTP connections validate resolved IPs before connecting, unwrapping IPv4-mapped IPv6, `6to4`, `Teredo`, and `NAT64` (`64:ff9b::/96`) embedded addresses and rejecting `0.0.0.0/8`, loopback (`127.0.0.0/8`, `::1`), link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`), multicast, and CGNAT (`100.64.0.0/10`) plus invalid ports.
   - RFC1918/ULA LAN ranges are blocked by default unless `ALLOW_PRIVATE_TARGETS=true`. Even when `ALLOW_PRIVATE_TARGETS=true`, user-supplied RSS/Atom feeds and brand-icon discovery enforce `allow_private=False` per-request so feed URLs cannot probe internal LAN services.
   - Outbound notifiers and icon fetches disable automatic redirect following (`follow_redirects=False`).
5. **Input, Parser & Header Sanitization:**
   - Streaming body size guard enforces a `2 MB` request cap across both `Content-Length` and chunked transfer encodings.
   - YAML watchlist imports restrict alias/anchor expansions (max `50`) and rule count (max `500`).
   - Audit log CSV exports neutralize spreadsheet formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) to protect analysts opening exports in Excel.
   - Generic webhook custom headers block reserved transport/signing headers (`Host`, `Content-Length`, `Connection`, `Authorization`, `Cookie`, `X-VulnPulse-*`), SMTP email subjects strip CR/LF characters to prevent header injection, and `PUBLIC_URL` validates `http`/`https` schemes with no embedded credentials.
6. **Sanitized Outputs & Content Security Policy:** Strict `Content-Security-Policy` (`script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `http`/`https`-only link sanitization in RSS/UI/notifiers, Slack mrkdwn escaping, Discord `allowed_mentions: {"parse": []}`, and magic-byte validation on cached/uploaded vendor icons and user profile avatars (PNG/JPEG/WebP/ICO only — SVG rejected and served with `CSP: default-src 'none'`).
7. **Secret-Free Logging & Audit Trail:** `httpx`/`httpcore` loggers are clamped to `WARNING`, root `RedactingFilter` masks webhook URLs, Telegram bot tokens, Bearer/Basic tokens, `client_secret`, and `Authorization` headers across formatted messages and tracebacks (`exc_text`), and sensitive exports/backup downloads are recorded in `audit_logs`.
8. **Resource Caps, Backups & Container Hardening:** Streamed HTTP response caps, WAL-safe `.zip` backups staged strictly inside `/data/backups/` with symlink skipping, `read_only: true` root filesystem, `/tmp:rw,noexec,nosuid,nodev,size=32m`, `pids_limit: 128`, `mem_limit: 256m`, `cap_drop: [ALL]`, `no-new-privileges:true`, non-root `appuser`, `umask 077`, and `/data` `0700` permissions.

---

## Production Hardening Checklist

1. **Set and back up `VULNPULSE_SECRET_KEY`:** Generate a random 32-byte key (`openssl rand -base64 32`) in `.env` so secrets are never tied solely to an auto-generated key file on disk.
2. **Terminate TLS via a reverse proxy:** Put VulnPulse behind Caddy/Nginx/Traefik/Cloudflare, bind VulnPulse to `BIND_ADDRESS=127.0.0.1`, set `COOKIE_SECURE=true`, set `FORWARDED_ALLOW_IPS=<proxy_ip>`, and set `ALLOWED_HOSTS=vulnpulse.yourdomain.com`.
3. **Keep `AUTH_MODE=local` unless using SSO:** Only set `AUTH_MODE=none` when all external access passes through an authenticating reverse proxy (Authelia, Authentik, Cloudflare Access).
4. **Leave `ALLOW_PRIVATE_TARGETS=false`:** Only enable it if you intentionally integrate with an internal SMTP relay, on-prem PSA, or LAN webhook receiver (RSS feeds and icon discovery always stay public-only).
5. **Protect `/data` & Backups:** Keep `/data` (and `/data/backups/*.zip`) out of public repositories, store `VULNPULSE_SECRET_KEY` in a separate secrets vault, and store backup archives securely.

---

## Verifying Generic Webhook HMAC Signatures

Generic Webhooks include `X-VulnPulse-Timestamp` (Unix seconds) and `X-VulnPulse-Signature` (`sha256=<hex>`). Verify both timestamp freshness and the HMAC over `f"{timestamp}.".encode() + raw_body`:

```python
import hashlib, hmac, time

def verify_webhook(secret: str, timestamp_header: str, sig_header: str, raw_body: bytes) -> bool:
    if abs(time.time() - int(timestamp_header)) > 300:
        return False
    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"),
        f"{timestamp_header}.".encode("ascii") + raw_body,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, sig_header)
```

---

## Residual Risks

- **DNS Rebinding / TOCTOU Window:** Outbound HTTP requests validate DNS resolution in the `httpx` request hook right before opening the socket, rather than pinning the socket IP directly.
- **Trusted Header Assumption (`AUTH_MODE=none`):** Only set `TRUSTED_USER_HEADER` when VulnPulse sits strictly behind an authenticating reverse proxy that strips/overwrites client-supplied identity headers.
- **Auto-Generated Key Proximity:** When `VULNPULSE_SECRET_KEY` is omitted, `/data/secret.key` resides in the same `/data` directory as `app.db`; configure `VULNPULSE_SECRET_KEY` via environment/secrets management in production.
