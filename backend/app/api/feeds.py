"""Custom RSS/Atom feed management and advisory listing endpoints."""

from __future__ import annotations

import base64
import binascii
import json
import sqlite3
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response

from app.database import parse_json_list, utc_now_iso
from app.security.rbac import require_role
from app.models import CustomIconUpload, RssFeedCreate, RssFeedOut, RssFeedUpdate, RssItemOut
from app.pollers.rss_poller import poll_rss_feeds
from app.services.audit import record_audit_from_request
from app.services.brand_icons import (
    delete_custom_feed_icon,
    fetch_vendor_icon,
    get_custom_feed_icon_version,
    has_custom_feed_icon,
    save_custom_feed_icon,
)
from app.services.dispatcher import dispatch_article_alerts
from app.utils.net_guard import BlockedDestinationError, assert_safe_url

router = APIRouter(prefix="/feeds", tags=["feeds"])


def _row_to_feed(row: Any, data_dir: Path | None = None) -> RssFeedOut:
    return RssFeedOut(
        id=row["id"],
        name=row["name"],
        url=row["url"],
        category=row["category"],
        enabled=bool(row["enabled"]),
        notify_enabled=bool(row["notify_enabled"]),
        notify_channel_ids=parse_json_list(row["notify_channel_ids_json"]),
        notify_seeded=bool(row["notify_seeded"]),
        keyword_filter=row["keyword_filter"] or "",
        last_polled_at=row["last_polled_at"],
        last_error=row["last_error"],
        created_at=row["created_at"],
        item_count=int(row["item_count"] or 0),
        has_custom_icon=has_custom_feed_icon(data_dir, int(row["id"])) if data_dir else False,
        icon_version=get_custom_feed_icon_version(data_dir, int(row["id"])) if data_dir else "",
    )


@router.get("", response_model=list[RssFeedOut])
async def list_feeds(
    request: Request,
    category: str = Query(default=""),
    exclude_category: str = Query(default="", max_length=60),
) -> list[RssFeedOut]:
    db = request.app.state.db
    clauses: list[str] = []
    params: list[Any] = []
    if category.strip():
        clauses.append("f.category = ?")
        params.append(category.strip())
    if exclude_category.strip():
        clauses.append("f.category != ?")
        params.append(exclude_category.strip())
    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    async with db.connect() as conn:
        cur = await conn.execute(
            f"""
            SELECT f.*, COUNT(i.id) AS item_count
            FROM rss_feeds f
            LEFT JOIN rss_items i ON i.feed_id = f.id
            {where_sql}
            GROUP BY f.id
            ORDER BY f.id ASC
            """,
            params,
        )
        return [_row_to_feed(r, request.app.state.config.data_dir) for r in await cur.fetchall()]


@router.post("", response_model=RssFeedOut, status_code=201, dependencies=[Depends(require_role("analyst"))])
async def create_feed(body: RssFeedCreate, request: Request) -> RssFeedOut:
    try:
        await assert_safe_url(body.url.strip(), allow_private=False)
    except BlockedDestinationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    db = request.app.state.db
    now = utc_now_iso()
    try:
        async with db.connect() as conn:
            cur = await conn.execute(
                """
                INSERT INTO rss_feeds (
                    name, url, category, enabled, notify_enabled,
                    notify_channel_ids_json, keyword_filter, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    body.name.strip(),
                    body.url.strip(),
                    body.category.strip(),
                    1 if body.enabled else 0,
                    1 if body.notify_enabled else 0,
                    json.dumps(body.notify_channel_ids),
                    body.keyword_filter.strip(),
                    now,
                ),
            )
            fid = cur.lastrowid
            await conn.commit()
            sel = await conn.execute(
                "SELECT f.*, 0 AS item_count FROM rss_feeds f WHERE f.id = ?",
                (fid,),
            )
            row = await sel.fetchone()
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=409, detail="A feed with this URL already exists.") from exc
    await record_audit_from_request(
        request,
        action="feed.created",
        category="config",
        target=row["name"],
        detail=f"Added {row['category']} feed '{row['name']}'.",
    )
    return _row_to_feed(row, request.app.state.config.data_dir)


@router.put("/{feed_id}", response_model=RssFeedOut, dependencies=[Depends(require_role("analyst"))])
async def update_feed(feed_id: int, body: RssFeedUpdate, request: Request) -> RssFeedOut:
    db = request.app.state.db
    async with db.connect() as conn:
        cur = await conn.execute("SELECT * FROM rss_feeds WHERE id = ?", (feed_id,))
        existing = await cur.fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="RSS feed not found.")

        name = body.name.strip() if body.name is not None else existing["name"]
        url = body.url.strip() if body.url is not None else existing["url"]
        if body.url is not None:
            try:
                await assert_safe_url(url, allow_private=False)
            except BlockedDestinationError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        category = body.category.strip() if body.category is not None else existing["category"]
        enabled = (1 if body.enabled else 0) if body.enabled is not None else existing["enabled"]
        notify_enabled = (
            (1 if body.notify_enabled else 0) if body.notify_enabled is not None else existing["notify_enabled"]
        )
        notify_cids_json = (
            json.dumps(body.notify_channel_ids)
            if body.notify_channel_ids is not None
            else existing["notify_channel_ids_json"]
        )
        keyword_filter = (
            body.keyword_filter.strip() if body.keyword_filter is not None else existing["keyword_filter"]
        )
        reset_cache = body.url is not None and body.url.strip() != existing["url"]

        try:
            await conn.execute(
                """
                UPDATE rss_feeds
                SET name = ?, url = ?, category = ?, enabled = ?,
                    notify_enabled = ?, notify_channel_ids_json = ?, keyword_filter = ?,
                    etag = CASE WHEN ? THEN NULL ELSE etag END,
                    last_modified = CASE WHEN ? THEN NULL ELSE last_modified END
                WHERE id = ?
                """,
                (
                    name,
                    url,
                    category,
                    enabled,
                    notify_enabled,
                    notify_cids_json,
                    keyword_filter,
                    reset_cache,
                    reset_cache,
                    feed_id,
                ),
            )
            await conn.commit()
        except sqlite3.IntegrityError as exc:
            raise HTTPException(status_code=409, detail="A feed with this URL already exists.") from exc

        sel = await conn.execute(
            """
            SELECT f.*, COUNT(i.id) AS item_count
            FROM rss_feeds f LEFT JOIN rss_items i ON i.feed_id = f.id
            WHERE f.id = ? GROUP BY f.id
            """,
            (feed_id,),
        )
        row = await sel.fetchone()
    return _row_to_feed(row, request.app.state.config.data_dir)


@router.patch("/{feed_id}/toggle-notify", response_model=RssFeedOut, dependencies=[Depends(require_role("analyst"))])
async def toggle_feed_notify(feed_id: int, request: Request) -> RssFeedOut:
    db = request.app.state.db
    async with db.connect() as conn:
        cur = await conn.execute("SELECT notify_enabled FROM rss_feeds WHERE id = ?", (feed_id,))
        row = await cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="RSS feed not found.")
        new_val = 0 if row["notify_enabled"] else 1
        await conn.execute("UPDATE rss_feeds SET notify_enabled = ? WHERE id = ?", (new_val, feed_id))
        await conn.commit()
        sel = await conn.execute(
            """
            SELECT f.*, COUNT(i.id) AS item_count
            FROM rss_feeds f LEFT JOIN rss_items i ON i.feed_id = f.id
            WHERE f.id = ? GROUP BY f.id
            """,
            (feed_id,),
        )
        updated = await sel.fetchone()
    return _row_to_feed(updated, request.app.state.config.data_dir)


@router.post("/{feed_id}/test-notify", dependencies=[Depends(require_role("analyst"))])
async def test_feed_notify(feed_id: int, request: Request) -> dict[str, Any]:
    db = request.app.state.db
    client = request.app.state.http_client
    async with db.connect() as conn:
        f_cur = await conn.execute("SELECT * FROM rss_feeds WHERE id = ?", (feed_id,))
        feed_row = await f_cur.fetchone()
        if not feed_row:
            raise HTTPException(status_code=404, detail="RSS feed not found.")

        i_cur = await conn.execute(
            """
            SELECT * FROM rss_items
            WHERE feed_id = ?
            ORDER BY COALESCE(published_at, created_at) DESC, id DESC
            LIMIT 1
            """,
            (feed_id,),
        )
        latest = await i_cur.fetchone()

    if latest:
        sample = {
            "title": latest["title"],
            "link": latest["link"],
            "summary": latest["summary"],
            "published_at": latest["published_at"],
            "cve_ids": parse_json_list(latest["cve_ids_json"]),
        }
    else:
        sample = {
            "title": f"[Sample Post] Latest Threat Research from {feed_row['name']}",
            "link": feed_row["url"],
            "summary": (
                f"This is a test article notification from {feed_row['name']}. "
                "New vendor research posts will include the article headline, summary excerpt, and direct link."
            ),
            "published_at": utc_now_iso(),
            "cve_ids": ["CVE-2026-00001"],
        }

    stats = await dispatch_article_alerts(db, client, dict(feed_row), [sample], is_test=True)
    return {"status": "ok", "dispatch": stats}


@router.patch("/{feed_id}/toggle", response_model=RssFeedOut, dependencies=[Depends(require_role("analyst"))])
async def toggle_feed(feed_id: int, request: Request) -> RssFeedOut:
    db = request.app.state.db
    async with db.connect() as conn:
        cur = await conn.execute("SELECT enabled FROM rss_feeds WHERE id = ?", (feed_id,))
        row = await cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="RSS feed not found.")
        new_val = 0 if row["enabled"] else 1
        await conn.execute("UPDATE rss_feeds SET enabled = ? WHERE id = ?", (new_val, feed_id))
        await conn.commit()
        sel = await conn.execute(
            """
            SELECT f.*, COUNT(i.id) AS item_count
            FROM rss_feeds f LEFT JOIN rss_items i ON i.feed_id = f.id
            WHERE f.id = ? GROUP BY f.id
            """,
            (feed_id,),
        )
        updated = await sel.fetchone()
    return _row_to_feed(updated, request.app.state.config.data_dir)


@router.delete("/{feed_id}", dependencies=[Depends(require_role("analyst"))])
async def delete_feed(feed_id: int, request: Request) -> dict[str, str]:
    db = request.app.state.db
    async with db.connect() as conn:
        cur = await conn.execute("DELETE FROM rss_feeds WHERE id = ?", (feed_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="RSS feed not found.")
        await conn.commit()
    delete_custom_feed_icon(request.app.state.config.data_dir, feed_id)
    await record_audit_from_request(
        request,
        action="feed.deleted",
        category="config",
        target=f"feed:{feed_id}",
        detail=f"Deleted feed #{feed_id}.",
    )
    return {"status": "deleted"}


@router.post("/{feed_id}/poll", dependencies=[Depends(require_role("analyst"))])
async def poll_single_feed(feed_id: int, request: Request) -> dict[str, Any]:
    db = request.app.state.db
    client = request.app.state.http_client
    async with db.connect() as conn:
        cur = await conn.execute("SELECT id FROM rss_feeds WHERE id = ?", (feed_id,))
        if not await cur.fetchone():
            raise HTTPException(status_code=404, detail="RSS feed not found.")
    return await poll_rss_feeds(db, client, feed_id=feed_id, force=True)


@router.get("/{feed_id}/icon")
async def get_feed_icon(feed_id: int, request: Request) -> Response:
    db = request.app.state.db
    client = request.app.state.http_client
    cfg = request.app.state.config

    async with db.connect() as conn:
        cur = await conn.execute("SELECT url FROM rss_feeds WHERE id = ?", (feed_id,))
        row = await cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="RSS feed not found.")

    result = await fetch_vendor_icon(client, cfg.data_dir, row["url"], feed_id=feed_id)
    if not result:
        raise HTTPException(status_code=404, detail="Vendor icon unavailable.")

    icon_bytes, media_type = result
    return Response(
        content=icon_bytes,
        media_type=media_type,
        headers={
            "Cache-Control": "no-store, max-age=0",
            "Content-Security-Policy": "default-src 'none'",
        },
    )


@router.post("/{feed_id}/icon", dependencies=[Depends(require_role("analyst"))])
async def upload_feed_icon(feed_id: int, body: CustomIconUpload, request: Request) -> dict[str, Any]:
    db = request.app.state.db
    cfg = request.app.state.config
    async with db.connect() as conn:
        cur = await conn.execute("SELECT id FROM rss_feeds WHERE id = ?", (feed_id,))
        if not await cur.fetchone():
            raise HTTPException(status_code=404, detail="RSS feed not found.")

    raw_b64 = body.image_base64.strip()
    if raw_b64.startswith("data:"):
        header, _, b64_part = raw_b64.partition(";base64,")
        if not b64_part or "svg" in header.lower():
            raise HTTPException(status_code=400, detail="Unsupported image data URL.")
        raw_b64 = b64_part

    try:
        raw_bytes = base64.b64decode(raw_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(status_code=400, detail="Invalid base64 image payload.") from exc

    try:
        mime = save_custom_feed_icon(cfg.data_dir, feed_id, raw_bytes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    await record_audit_from_request(
        request,
        action="feed.logo_uploaded",
        category="config",
        target=f"feed:{feed_id}",
        detail=f"Uploaded custom {mime} vendor logo for feed #{feed_id}.",
    )
    return {
        "status": "ok",
        "content_type": mime,
        "has_custom_icon": True,
        "icon_version": get_custom_feed_icon_version(cfg.data_dir, feed_id),
    }


@router.delete("/{feed_id}/icon", dependencies=[Depends(require_role("analyst"))])
async def reset_feed_icon(feed_id: int, request: Request) -> dict[str, Any]:
    db = request.app.state.db
    cfg = request.app.state.config
    async with db.connect() as conn:
        cur = await conn.execute("SELECT id FROM rss_feeds WHERE id = ?", (feed_id,))
        if not await cur.fetchone():
            raise HTTPException(status_code=404, detail="RSS feed not found.")
    removed = delete_custom_feed_icon(cfg.data_dir, feed_id)
    await record_audit_from_request(
        request,
        action="feed.logo_reset",
        category="config",
        target=f"feed:{feed_id}",
        detail=f"Reset custom logo for feed #{feed_id}.",
    )
    return {"status": "reset", "removed": removed, "has_custom_icon": False, "icon_version": ""}


@router.get("/items")
async def list_feed_items(
    request: Request,
    feed_id: int | None = None,
    category: str = Query(default="", max_length=60),
    exclude_category: str = Query(default="", max_length=60),
    q: str = Query(default="", max_length=200),
    has_cve: bool = False,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    db = request.app.state.db
    clauses: list[str] = []
    params: list[Any] = []

    if feed_id is not None:
        clauses.append("i.feed_id = ?")
        params.append(feed_id)
    if category.strip():
        clauses.append("f.category = ?")
        params.append(category.strip())
    if exclude_category.strip():
        clauses.append("f.category != ?")
        params.append(exclude_category.strip())
    if q.strip():
        like = f"%{q.strip()}%"
        clauses.append("(i.title LIKE ? OR i.summary LIKE ? OR i.cve_ids_json LIKE ?)")
        params.extend([like, like, like])
    if has_cve:
        clauses.append("i.cve_ids_json != '[]'")

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

    async with db.connect() as conn:
        cnt_cur = await conn.execute(
            f"""
            SELECT COUNT(*)
            FROM rss_items i
            JOIN rss_feeds f ON f.id = i.feed_id
            {where_sql}
            """,
            params,
        )
        total = int((await cnt_cur.fetchone())[0])

        rows_cur = await conn.execute(
            f"""
            SELECT i.*, f.name AS feed_name, f.category AS feed_category
            FROM rss_items i
            JOIN rss_feeds f ON f.id = i.feed_id
            {where_sql}
            ORDER BY COALESCE(i.published_at, i.created_at) DESC, i.id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, limit, offset],
        )
        items = [
            RssItemOut(
                id=r["id"],
                feed_id=r["feed_id"],
                feed_name=r["feed_name"],
                feed_category=r["feed_category"],
                guid=r["guid"],
                title=r["title"],
                link=r["link"],
                summary=r["summary"],
                published_at=r["published_at"],
                cve_ids=parse_json_list(r["cve_ids_json"]),
                created_at=r["created_at"],
                icon_version=get_custom_feed_icon_version(request.app.state.config.data_dir, int(r["feed_id"])),
            ).model_dump()
            for r in await rows_cur.fetchall()
        ]

    return {"items": items, "total": total, "limit": limit, "offset": offset}
