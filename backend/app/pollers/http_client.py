"""Pooled async HTTP client with SSRF guard, response size caps, and conditional caching."""

from __future__ import annotations

from typing import Any

import httpx

from app.database import Database, utc_now_iso
from app.utils.net_guard import guard_request_hook


class ResponseTooLargeError(httpx.RequestError):
    """Raised when an upstream response exceeds max_bytes."""


def create_http_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        timeout=httpx.Timeout(connect=10.0, read=25.0, write=10.0, pool=5.0),
        follow_redirects=True,
        max_redirects=5,
        event_hooks={"request": [guard_request_hook]},
        headers={
            "User-Agent": "VulnPulse/1.0 (+https://github.com/vulnpulse/vulnpulse)",
            "Accept": "application/json, application/xml, text/xml, application/rss+xml, */*",
        },
    )


async def get_limited(
    client: httpx.AsyncClient,
    url: str,
    *,
    max_bytes: int,
    allow_private: bool | None = None,
    **kwargs: Any,
) -> httpx.Response:
    """Stream a GET response and abort if Content-Length or actual bytes exceed max_bytes."""
    if allow_private is not None:
        ext = dict(kwargs.pop("extensions", None) or {})
        ext["vp_allow_private"] = bool(allow_private)
        kwargs["extensions"] = ext
    async with client.stream("GET", url, **kwargs) as resp:
        raw_cl = resp.headers.get("Content-Length")
        if raw_cl:
            try:
                if int(raw_cl) > max_bytes:
                    raise ResponseTooLargeError(
                        f"Response Content-Length ({raw_cl}) exceeds {max_bytes} bytes.",
                        request=resp.request,
                    )
            except ValueError:
                pass

        buf = bytearray()
        async for chunk in resp.aiter_bytes():
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise ResponseTooLargeError(
                    f"Response body exceeded {max_bytes} byte limit.",
                    request=resp.request,
                )

        clean_headers = httpx.Headers(
            [(k, v) for k, v in resp.headers.raw if k.lower() != b"content-encoding"]
        )
        return httpx.Response(
            status_code=resp.status_code,
            headers=clean_headers,
            content=bytes(buf),
            request=resp.request,
        )


async def fetch_with_cache(
    client: httpx.AsyncClient,
    db: Database,
    url: str,
    extra_headers: dict[str, str] | None = None,
    bypass_cache: bool = False,
    max_bytes: int = 20 * 1024 * 1024,
    allow_private: bool | None = None,
) -> tuple[httpx.Response | None, int, bool]:
    """Fetch URL with ETag/If-Modified-Since headers stored in http_cache.

    Returns (response, status_code, not_modified).
    """
    headers = dict(extra_headers or {})
    if not bypass_cache:
        async with db.connect() as conn:
            cursor = await conn.execute(
                "SELECT etag, last_modified FROM http_cache WHERE url = ?",
                (url,),
            )
            row = await cursor.fetchone()
            if row:
                if row["etag"]:
                    headers["If-None-Match"] = row["etag"]
                if row["last_modified"]:
                    headers["If-Modified-Since"] = row["last_modified"]

    resp = await get_limited(client, url, max_bytes=max_bytes, allow_private=allow_private, headers=headers)
    now = utc_now_iso()

    if resp.status_code == 304:
        async with db.connect() as conn:
            await conn.execute(
                """
                UPDATE http_cache
                SET last_checked_at = ?, last_status = 304
                WHERE url = ?
                """,
                (now, url),
            )
            await conn.commit()
        return None, 304, True

    resp.raise_for_status()

    etag = resp.headers.get("ETag")
    last_mod = resp.headers.get("Last-Modified")
    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO http_cache (url, etag, last_modified, last_checked_at, last_status)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(url) DO UPDATE SET
                etag = COALESCE(excluded.etag, http_cache.etag),
                last_modified = COALESCE(excluded.last_modified, http_cache.last_modified),
                last_checked_at = excluded.last_checked_at,
                last_status = excluded.last_status
            """,
            (url, etag, last_mod, now, resp.status_code),
        )
        await conn.commit()

    return resp, resp.status_code, False
