"""NinjaOne RMM OAuth2 sync (aggregated company exposure) and CVE matching."""

from __future__ import annotations

import logging
import re
from typing import Any

import httpx

from app.database import Database, parse_json_list, utc_now_iso
from app.utils.redact import redact_secrets

logger = logging.getLogger("vulnpulse.ninjaone")

SECRET_MASK = "********"
_GENERIC_TOKENS = {
    "inc",
    "llc",
    "ltd",
    "corp",
    "corporation",
    "company",
    "software",
    "systems",
    "technologies",
    "technology",
    "foundation",
    "the",
    "for",
    "and",
    "with",
    "server",
    "client",
    "desktop",
    "enterprise",
    "pro",
    "standard",
    "edition",
    "service",
    "services",
    "agent",
    "update",
    "tool",
    "tools",
    "suite",
    "viewer",
    "reader",
    "runtime",
}
_TOKEN_ALIASES: dict[str, list[str]] = {
    "fortinet": ["forticlient", "fortios", "fortigate"],
    "forticlient": ["fortinet"],
    "ubiquiti": ["unifi"],
    "unifi": ["ubiquiti"],
    "connectwise": ["screenconnect", "connectwise control"],
    "screenconnect": ["connectwise control"],
    "macos": ["os x", "mac os"],
    "apple": ["macos", "safari", "itunes", "icloud"],
    "vmware": ["workstation", "horizon", "vmtools", "vmware tools"],
    "microsoft": ["windows", ".net", "edge", "office", "365", "sql server", "teams", "defender", "exchange"],
    ".net framework": [".net", "dotnet"],
    ".net": ["dotnet", ".net framework"],
    "google": ["chrome"],
    "chrome": ["google chrome"],
    "mozilla": ["firefox", "thunderbird"],
    "adobe": ["acrobat", "reader", "creative cloud"],
    "crowdstrike": ["falcon"],
    "sophos": ["endpoint", "intercept x"],
    "huntress": ["huntress"],
    "ninjaone": ["ninjarmm", "ninja"],
}


def _normalize_base_url(url: str) -> str:
    return (url or "https://app.ninjarmm.com").strip().rstrip("/")


async def get_ninjaone_config(db: Database, *, include_secret: bool = False) -> dict[str, Any]:
    enabled = (await db.get_setting("ninjaone_enabled", "false")).lower() == "true"
    base_url = _normalize_base_url(await db.get_setting("ninjaone_base_url", "https://app.ninjarmm.com"))
    client_id = (await db.get_setting("ninjaone_client_id", "")).strip()
    secret = (await db.get_secret_setting("ninjaone_client_secret", "")).strip()
    try:
        interval = max(15, min(1440, int(await db.get_setting("ninjaone_sync_interval_minutes", "240") or 240)))
    except ValueError:
        interval = 240
    per_company = (await db.get_setting("ninjaone_per_company_tickets", "false")).lower() == "true"
    try:
        max_tickets = max(1, min(50, int(await db.get_setting("ninjaone_max_company_tickets_per_cve", "10") or 10)))
    except ValueError:
        max_tickets = 10
    fallback = (await db.get_setting("ninjaone_fallback_to_internal", "true")).lower() == "true"
    last_sync_at = await db.get_setting("ninjaone_last_sync_at", "")
    last_error = await db.get_setting("ninjaone_last_error", "")

    async with db.connect() as conn:
        org_cnt = int((await (await conn.execute("SELECT COUNT(*) FROM ninjaone_orgs")).fetchone())[0] or 0)
        internal_cnt = int((await (await conn.execute("SELECT COUNT(*) FROM ninjaone_orgs WHERE is_internal = 1")).fetchone())[0] or 0)
        mapped_cnt = int((await (await conn.execute("SELECT COUNT(*) FROM ninjaone_orgs WHERE cw_company_identifier != ''")).fetchone())[0] or 0)
        sw_cnt = int((await (await conn.execute("SELECT COUNT(*) FROM ninjaone_software_agg")).fetchone())[0] or 0)
        dev_sum = int((await (await conn.execute("SELECT COALESCE(SUM(device_count), 0) FROM ninjaone_orgs")).fetchone())[0] or 0)

    return {
        "enabled": enabled,
        "base_url": base_url,
        "client_id": client_id,
        "client_secret": secret if include_secret else (SECRET_MASK if secret else ""),
        "client_secret_set": bool(secret),
        "sync_interval_minutes": interval,
        "per_company_tickets": per_company,
        "max_company_tickets_per_cve": max_tickets,
        "fallback_to_internal": fallback,
        "last_sync_at": last_sync_at,
        "last_error": last_error,
        "org_count": org_cnt,
        "internal_org_count": internal_cnt,
        "mapped_org_count": mapped_cnt,
        "total_devices": dev_sum,
        "software_entries": sw_cnt,
    }


async def save_ninjaone_config(db: Database, data: dict[str, Any]) -> dict[str, Any]:
    existing_url = _normalize_base_url(await db.get_setting("ninjaone_base_url", "https://app.ninjarmm.com"))
    existing_secret = (await db.get_secret_setting("ninjaone_client_secret", "")).strip()
    new_url = _normalize_base_url(str(data.get("base_url") or ""))
    raw_secret = data.get("client_secret")
    cleaned_secret = str(raw_secret).strip() if raw_secret is not None else ""
    fresh_secret_provided = raw_secret is not None and cleaned_secret not in ("", SECRET_MASK)

    if existing_secret and new_url != existing_url and not fresh_secret_provided:
        raise ValueError("Changing NinjaOne Base URL requires re-entering Client Secret.")

    await db.set_setting("ninjaone_enabled", "true" if data.get("enabled") else "false")
    await db.set_setting("ninjaone_base_url", new_url)
    await db.set_setting("ninjaone_client_id", str(data.get("client_id") or "").strip())

    if raw_secret is not None:
        if cleaned_secret == "":
            await db.set_secret_setting("ninjaone_client_secret", "")
        elif cleaned_secret != SECRET_MASK:
            await db.set_secret_setting("ninjaone_client_secret", cleaned_secret)

    interval = max(15, min(1440, int(data.get("sync_interval_minutes") or 240)))
    await db.set_setting("ninjaone_sync_interval_minutes", str(interval))
    await db.set_setting("ninjaone_per_company_tickets", "true" if data.get("per_company_tickets") else "false")
    max_t = max(1, min(50, int(data.get("max_company_tickets_per_cve") or 10)))
    await db.set_setting("ninjaone_max_company_tickets_per_cve", str(max_t))
    await db.set_setting("ninjaone_fallback_to_internal", "true" if data.get("fallback_to_internal", True) else "false")
    return await get_ninjaone_config(db, include_secret=False)


async def fetch_ninjaone_token(
    client: httpx.AsyncClient,
    base_url: str,
    client_id: str,
    client_secret: str,
) -> str:
    url = f"{_normalize_base_url(base_url)}/ws/oauth/token"
    resp = await client.post(
        url,
        data={
            "grant_type": "client_credentials",
            "client_id": client_id.strip(),
            "client_secret": client_secret.strip(),
            "scope": "monitoring",
        },
        headers={"Accept": "application/json"},
        follow_redirects=False,
    )
    if 300 <= resp.status_code < 400:
        raise ValueError(f"NinjaOne token endpoint redirected (HTTP {resp.status_code}); verify Region Base URL.")
    resp.raise_for_status()
    payload = resp.json()
    token = (payload.get("access_token") or "").strip()
    if not token:
        raise ValueError("NinjaOne OAuth response did not include access_token.")
    return token


async def test_ninjaone_connection(client: httpx.AsyncClient, cfg: dict[str, Any]) -> tuple[bool, str, int]:
    base_url = _normalize_base_url(str(cfg.get("base_url") or ""))
    client_id = str(cfg.get("client_id") or "").strip()
    client_secret = str(cfg.get("client_secret") or "").strip()
    if not base_url or not client_id or not client_secret:
        return False, "Base URL, Client ID, and Client Secret are required.", 0

    try:
        token = await fetch_ninjaone_token(client, base_url, client_id, client_secret)
        resp = await client.get(
            f"{base_url}/v2/organizations",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            follow_redirects=False,
        )
        if 300 <= resp.status_code < 400:
            return False, f"Organizations endpoint redirected (HTTP {resp.status_code}).", 0
        resp.raise_for_status()
        orgs = resp.json()
        count = len(orgs) if isinstance(orgs, list) else 0
        return True, f"Connected to NinjaOne ({count} organization(s) visible).", count
    except Exception as exc:
        return False, f"NinjaOne connection failed: {redact_secrets(str(exc))}", 0


async def sync_ninjaone_inventory(db: Database, client: httpx.AsyncClient) -> dict[str, Any]:
    """Stream NinjaOne orgs, devices, and software into compact company-level aggregates (no device rows stored)."""
    cfg = await get_ninjaone_config(db, include_secret=True)
    base_url = cfg["base_url"]
    client_id = cfg["client_id"]
    client_secret = cfg["client_secret"]
    if not client_id or not client_secret:
        raise ValueError("NinjaOne Client ID and Client Secret must be configured first.")

    now = utc_now_iso()
    try:
        token = await fetch_ninjaone_token(client, base_url, client_id, client_secret)
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}

        truncated = False

        # 1. Organizations (cursor-paginated)
        org_names: dict[int, str] = {}
        org_after = 0
        org_page_size = 1000
        for _ in range(25):
            org_params: dict[str, Any] = {"pageSize": org_page_size}
            if org_after > 0:
                org_params["after"] = org_after
            org_resp = await client.get(
                f"{base_url}/v2/organizations",
                headers=headers,
                params=org_params,
                follow_redirects=False,
            )
            org_resp.raise_for_status()
            orgs_raw = org_resp.json()
            if not isinstance(orgs_raw, list) or not orgs_raw:
                break
            max_oid = org_after
            for o in orgs_raw:
                oid = o.get("id")
                if oid is None:
                    continue
                oid_int = int(oid)
                if oid_int > max_oid:
                    max_oid = oid_int
                org_names[oid_int] = str(o.get("name") or f"Org {oid_int}").strip()
            if len(orgs_raw) < org_page_size or max_oid <= org_after:
                break
            org_after = max_oid
        else:
            truncated = True
            logger.warning("NinjaOne organizations sync hit 25-page safety cap; inventory may be truncated.")

        # 2. Devices (paginated cursor -> temporary in-memory map {device_id: org_id}, never persisted)
        device_org_map: dict[int, int] = {}
        org_device_counts: dict[int, int] = {}
        os_agg_devices: dict[tuple[int, str, str, str], set[int]] = {}
        after = 0
        page_size = 1000
        for _ in range(50):
            params: dict[str, Any] = {"pageSize": page_size}
            if after > 0:
                params["after"] = after
            d_resp = await client.get(f"{base_url}/v2/devices", headers=headers, params=params, follow_redirects=False)
            d_resp.raise_for_status()
            batch = d_resp.json()
            if not isinstance(batch, list) or not batch:
                break
            max_id = after
            for dev in batch:
                did = dev.get("id")
                oid = dev.get("organizationId")
                if did is None:
                    continue
                did_int = int(did)
                if did_int > max_id:
                    max_id = did_int
                if oid is None:
                    continue
                oid_int = int(oid)
                device_org_map[did_int] = oid_int
                org_device_counts[oid_int] = org_device_counts.get(oid_int, 0) + 1
                os_obj = dev.get("os") if isinstance(dev.get("os"), dict) else {}
                os_name = str(os_obj.get("name") or "").strip()
                os_build = str(os_obj.get("buildNumber") or os_obj.get("releaseId") or "").strip()
                if os_name:
                    os_agg_devices.setdefault((oid_int, "__OS__", os_name[:180], os_build[:80]), set()).add(did_int)
            if len(batch) < page_size or max_id <= after:
                break
            after = max_id
        else:
            truncated = True
            logger.warning("NinjaOne devices sync hit 50-page safety cap; inventory may be truncated.")

        # 3. Software inventory query (streamed aggregation by org + publisher + software + version)
        sw_agg_devices: dict[tuple[int, str, str, str], set[int]] = dict(os_agg_devices)
        cursor_name: str | None = None
        for _ in range(250):
            params = {"pageSize": 2000}
            if cursor_name:
                params["cursor"] = cursor_name
            s_resp = await client.get(
                f"{base_url}/v2/queries/software",
                headers=headers,
                params=params,
                follow_redirects=False,
            )
            s_resp.raise_for_status()
            payload = s_resp.json()
            if isinstance(payload, dict):
                rows = payload.get("results") or []
                next_cursor = (payload.get("cursor") or {}).get("name") if isinstance(payload.get("cursor"), dict) else None
            elif isinstance(payload, list):
                rows = payload
                next_cursor = None
            else:
                break

            if not rows:
                break
            for item in rows:
                did = item.get("deviceId")
                sw_name = str(item.get("name") or "").strip()
                if did is None or not sw_name:
                    continue
                oid_int = device_org_map.get(int(did))
                if oid_int is None:
                    continue
                pub = str(item.get("publisher") or "").strip()[:120]
                ver = str(item.get("version") or "").strip()[:80]
                sw_agg_devices.setdefault((oid_int, pub, sw_name[:180], ver), set()).add(int(did))

            if not next_cursor or next_cursor == cursor_name:
                break
            cursor_name = str(next_cursor)
        else:
            truncated = True
            logger.warning("NinjaOne software sync hit 250-page safety cap; inventory may be truncated.")

        # Discard device-level mapping immediately after aggregation
        device_org_map.clear()

        seen_org_ids = sorted(set(org_names.keys()) | set(org_device_counts.keys()))

        async with db.connect() as conn:
            for oid, oname in org_names.items():
                await conn.execute(
                    """
                    INSERT INTO ninjaone_orgs (org_id, org_name, device_count, cw_company_identifier, is_internal, updated_at)
                    VALUES (?, ?, ?, '', 0, ?)
                    ON CONFLICT(org_id) DO UPDATE SET
                        org_name = excluded.org_name,
                        device_count = excluded.device_count,
                        updated_at = excluded.updated_at
                    """,
                    (oid, oname, org_device_counts.get(oid, 0), now),
                )
            # Also ensure any org referenced only by devices exists
            for oid, cnt in org_device_counts.items():
                if oid not in org_names:
                    await conn.execute(
                        """
                        INSERT INTO ninjaone_orgs (org_id, org_name, device_count, cw_company_identifier, is_internal, updated_at)
                        VALUES (?, ?, ?, '', 0, ?)
                        ON CONFLICT(org_id) DO UPDATE SET
                            device_count = excluded.device_count,
                            updated_at = excluded.updated_at
                        """,
                        (oid, f"Org {oid}", cnt, now),
                    )

            if seen_org_ids:
                placeholders = ",".join("?" for _ in seen_org_ids)
                await conn.execute(
                    f"""
                    DELETE FROM ninjaone_orgs
                    WHERE org_id NOT IN ({placeholders})
                      AND cw_company_identifier = ''
                      AND is_internal = 0
                    """,
                    seen_org_ids,
                )
                await conn.execute(
                    f"""
                    UPDATE ninjaone_orgs
                    SET device_count = 0, updated_at = ?
                    WHERE org_id NOT IN ({placeholders})
                    """,
                    [now, *seen_org_ids],
                )

            await conn.execute("DELETE FROM ninjaone_software_agg")
            await conn.executemany(
                """
                INSERT INTO ninjaone_software_agg (org_id, publisher, software_name, version, device_count, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (oid, pub, sname, ver, len(dev_ids), now)
                    for (oid, pub, sname, ver), dev_ids in sw_agg_devices.items()
                    if dev_ids
                ],
            )
            await conn.commit()

        await db.set_setting("ninjaone_last_sync_at", now)
        await db.set_setting("ninjaone_last_error", "")
        return {
            "status": "ok",
            "orgs": len(org_names),
            "total_devices": sum(org_device_counts.values()),
            "software_aggregates": len(sw_agg_devices),
            "truncated": truncated,
        }
    except Exception as exc:
        err = redact_secrets(str(exc))[:300]
        await db.set_setting("ninjaone_last_error", err)
        raise


def _extract_vuln_search_tokens(vuln: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Return (vendor_tokens, product_tokens) extracted from a CVE row for matching against aggregated software."""
    vendor_raw = str(vuln.get("vendor") or "")
    product_raw = str(vuln.get("product") or "")
    cpes = vuln.get("cpe_matches")
    if isinstance(cpes, str):
        cpes = parse_json_list(cpes)

    cpe_vendors: list[str] = []
    cpe_products: list[str] = []
    for crit in cpes or []:
        parts = str(crit).split(":")
        if len(parts) >= 5:
            v = parts[3].replace("_", " ").strip().lower()
            p = parts[4].replace("_", " ").strip().lower()
            if v and v != "*":
                cpe_vendors.append(v)
            if p and p != "*":
                cpe_products.append(p)

    def _split_clean(raw: str) -> list[str]:
        tokens: list[str] = []
        for chunk in re.split(r"[,;/()]+", raw.lower()):
            cleaned = chunk.strip()
            if len(cleaned) >= 3 and cleaned not in _GENERIC_TOKENS:
                tokens.append(cleaned)
        return tokens

    v_toks = _split_clean(vendor_raw) + cpe_vendors
    p_toks = _split_clean(product_raw) + cpe_products

    # Deduplicate and expand safe product aliases
    expanded_v: list[str] = []
    seen_v: set[str] = set()
    for t in v_toks:
        if t not in seen_v:
            seen_v.add(t)
            expanded_v.append(t)

    expanded_p: list[str] = []
    seen_p: set[str] = set()
    for t in p_toks:
        if t not in seen_p:
            seen_p.add(t)
            expanded_p.append(t)

    for p in list(expanded_p):
        for alias in _TOKEN_ALIASES.get(p, []):
            if alias not in seen_p:
                seen_p.add(alias)
                expanded_p.append(alias)

    if not expanded_p:
        for v in list(expanded_v):
            for alias in _TOKEN_ALIASES.get(v, []):
                if alias not in seen_p:
                    seen_p.add(alias)
                    expanded_p.append(alias)

    return expanded_v, expanded_p


def _token_matches(token: str, text: str) -> bool:
    if not token or not text:
        return False
    return re.search(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", text) is not None


async def match_cve_to_ninjaone_orgs(db: Database, vuln: dict[str, Any]) -> list[dict[str, Any]]:
    """Cross-reference a CVE against company-level NinjaOne software/OS aggregates."""
    vendor_tokens, product_tokens = _extract_vuln_search_tokens(vuln)
    if not vendor_tokens and not product_tokens:
        return []

    async with db.connect() as conn:
        cur = await conn.execute(
            """
            SELECT a.org_id, a.publisher, a.software_name, a.version, a.device_count,
                   o.org_name, o.device_count AS org_total_devices, o.cw_company_identifier, o.is_internal
            FROM ninjaone_software_agg a
            JOIN ninjaone_orgs o ON o.org_id = a.org_id
            WHERE a.device_count > 0
            ORDER BY a.device_count DESC
            """
        )
        rows = [dict(r) for r in await cur.fetchall()]

    if not rows:
        return []

    by_org: dict[int, dict[str, Any]] = {}
    for row in rows:
        pub = (row["publisher"] or "").lower()
        sw = (row["software_name"] or "").lower()
        is_os = pub == "__os__"

        if product_tokens and vendor_tokens:
            prod_hit = any(_token_matches(tok, sw) for tok in product_tokens)
            vend_hit = any(_token_matches(tok, pub) or _token_matches(tok, sw) for tok in vendor_tokens)
            strong_prod_hit = any(len(tok) >= 6 and _token_matches(tok, sw) for tok in product_tokens)
            matched = prod_hit and (vend_hit or is_os or not pub or strong_prod_hit)
        elif product_tokens:
            matched = any(_token_matches(tok, sw) for tok in product_tokens)
        else:
            vend_hit = any(_token_matches(tok, pub) or _token_matches(tok, sw) for tok in vendor_tokens)
            alias_hit = any(
                _token_matches(alias, sw)
                for v in vendor_tokens
                for alias in _TOKEN_ALIASES.get(v, [])
            )
            matched = vend_hit or alias_hit

        if not matched:
            continue

        oid = int(row["org_id"])
        entry = by_org.get(oid)
        if not entry:
            entry = {
                "org_id": oid,
                "org_name": row["org_name"],
                "total_devices": int(row["org_total_devices"] or 0),
                "cw_company_identifier": row["cw_company_identifier"] or "",
                "is_internal": bool(row["is_internal"]),
                "affected_device_count": 0,
                "matched_software": [],
                "_seen_labels": set(),
                "_sw_counts": {},
            }
            by_org[oid] = entry

        # Sum counts across versions of the same software name (capped by org total) and take max across distinct matched titles
        cnt = int(row["device_count"] or 0)
        sw_key = sw.strip()
        sw_total = entry["_sw_counts"].get(sw_key, 0) + cnt
        if entry["total_devices"] > 0:
            sw_total = min(sw_total, entry["total_devices"])
        entry["_sw_counts"][sw_key] = sw_total

        label = f"{row['software_name']} ({cnt})" if not row["version"] else f"{row['software_name']} {row['version']} ({cnt})"
        if label not in entry["_seen_labels"] and len(entry["matched_software"]) < 5:
            entry["_seen_labels"].add(label)
            entry["matched_software"].append(label)

    results = []
    for entry in by_org.values():
        entry.pop("_seen_labels", None)
        sw_counts = entry.pop("_sw_counts", {})
        if sw_counts:
            entry["affected_device_count"] = max(sw_counts.values())
        if entry["total_devices"] > 0:
            entry["affected_device_count"] = min(entry["affected_device_count"], entry["total_devices"])
        results.append(entry)

    results.sort(key=lambda r: (r["affected_device_count"], r["total_devices"]), reverse=True)
    return results
