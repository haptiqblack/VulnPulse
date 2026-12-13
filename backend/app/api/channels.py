"""Notification channel configuration and Test Alert endpoints."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from app.database import utc_now_iso
from app.security.rbac import has_role, require_role
from app.models import ChannelCreate, ChannelOut, ChannelTypeMeta, ChannelUpdate
from app.notifiers import (
    decrypt_channel_config,
    encrypt_channel_config,
    get_notifier,
    list_channel_types,
)
from app.notifiers.base import SecretReentryRequired
from app.notifiers.connectwise import ConnectWiseNotifier
from app.services.audit import record_audit_from_request
from app.utils.net_guard import BlockedDestinationError, assert_safe_host_sync, assert_safe_url
from app.utils.redact import redact_secrets

router = APIRouter(prefix="/channels", tags=["channels"])


async def _validate_channel_destination(channel_type: str, config: dict[str, Any]) -> None:
    try:
        if channel_type in {"teams", "slack", "discord", "webhook"}:
            url = (config.get("webhook_url") or "").strip()
            if url:
                await assert_safe_url(url)
        elif channel_type == "connectwise":
            url = (config.get("site_url") or "").strip()
            if url:
                await assert_safe_url(url)
        elif channel_type == "smtp":
            host = (config.get("host") or "").strip()
            port = int(config.get("port") or 587)
            if host:
                await asyncio.to_thread(assert_safe_host_sync, host, port)
    except BlockedDestinationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid destination configuration: {exc}") from exc


def _row_to_channel(row: Any, db: Any, *, include_config: bool = True) -> ChannelOut:
    masked_cfg: dict[str, Any] = {}
    if include_config:
        notifier = get_notifier(row["channel_type"])
        plain_cfg = (
            decrypt_channel_config(db.secret_box, row["channel_type"], row["config_json"])
            if db.secret_box
            else json.loads(row["config_json"] or "{}")
        )
        masked_cfg = notifier.mask_config(plain_cfg) if notifier else plain_cfg
    return ChannelOut(
        id=row["id"],
        name=row["name"],
        channel_type=row["channel_type"],
        config=masked_cfg,
        enabled=bool(row["enabled"]),
        last_test_at=row["last_test_at"],
        last_test_status=row["last_test_status"],
        last_test_error=row["last_test_error"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


@router.get("/types", response_model=list[ChannelTypeMeta], dependencies=[Depends(require_role("admin"))])
async def get_channel_types() -> list[ChannelTypeMeta]:
    return list_channel_types()


class ConnectWiseOptionsRequest(BaseModel):
    channel_id: int | None = None
    config: dict[str, Any] = Field(default_factory=dict)
    board_name: str = ""


@router.post("/connectwise/options", dependencies=[Depends(require_role("admin"))])
async def fetch_connectwise_options(body: ConnectWiseOptionsRequest, request: Request) -> dict[str, Any]:
    db = request.app.state.db
    existing_cfg: dict[str, Any] = {}
    if body.channel_id is not None:
        async with db.connect() as conn:
            cur = await conn.execute(
                "SELECT * FROM notification_channels WHERE id = ? AND channel_type = 'connectwise'",
                (int(body.channel_id),),
            )
            existing = await cur.fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="ConnectWise channel not found.")
        existing_cfg = (
            decrypt_channel_config(db.secret_box, "connectwise", existing["config_json"])
            if db.secret_box
            else json.loads(existing["config_json"] or "{}")
        )

    try:
        merged_cfg = ConnectWiseNotifier.merge_secrets(body.config, existing_cfg)
    except SecretReentryRequired as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    await _validate_channel_destination("connectwise", merged_cfg)
    try:
        return await ConnectWiseNotifier().fetch_metadata_options(
            request.app.state.http_client,
            merged_cfg,
            board_name=body.board_name,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=redact_secrets(str(exc))) from exc


@router.get("", response_model=list[ChannelOut])
async def list_channels(request: Request) -> list[ChannelOut]:
    db = request.app.state.db
    is_admin = has_role(getattr(request.state, "role", None), "admin")
    async with db.connect() as conn:
        cur = await conn.execute("SELECT * FROM notification_channels ORDER BY id DESC")
        return [_row_to_channel(r, db, include_config=is_admin) for r in await cur.fetchall()]


@router.post("", response_model=ChannelOut, status_code=201, dependencies=[Depends(require_role("admin"))])
async def create_channel(body: ChannelCreate, request: Request) -> ChannelOut:
    notifier = get_notifier(body.channel_type)
    if not notifier:
        raise HTTPException(status_code=400, detail=f"Unsupported channel type '{body.channel_type}'.")

    clean_cfg = notifier.merge_secrets(body.config, {})
    await _validate_channel_destination(notifier.channel_type, clean_cfg)

    db = request.app.state.db
    stored_cfg = (
        encrypt_channel_config(db.secret_box, notifier.channel_type, clean_cfg)
        if db.secret_box
        else clean_cfg
    )
    now = utc_now_iso()
    async with db.connect() as conn:
        cur = await conn.execute(
            """
            INSERT INTO notification_channels (
                name, channel_type, config_json, enabled, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                body.name.strip(),
                notifier.channel_type,
                json.dumps(stored_cfg),
                1 if body.enabled else 0,
                now,
                now,
            ),
        )
        cid = cur.lastrowid
        await conn.commit()
        sel = await conn.execute("SELECT * FROM notification_channels WHERE id = ?", (cid,))
        row = await sel.fetchone()

    await record_audit_from_request(
        request,
        action="channel.created",
        category="config",
        target=row["name"],
        detail=f"Created {notifier.channel_type} channel '{row['name']}'.",
    )
    return _row_to_channel(row, db)


@router.put("/{channel_id}", response_model=ChannelOut, dependencies=[Depends(require_role("admin"))])
async def update_channel(channel_id: int, body: ChannelUpdate, request: Request) -> ChannelOut:
    db = request.app.state.db
    now = utc_now_iso()
    async with db.connect() as conn:
        cur = await conn.execute("SELECT * FROM notification_channels WHERE id = ?", (channel_id,))
        existing = await cur.fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Notification channel not found.")

        notifier = get_notifier(existing["channel_type"])
        existing_cfg = (
            decrypt_channel_config(db.secret_box, existing["channel_type"], existing["config_json"])
            if db.secret_box
            else json.loads(existing["config_json"] or "{}")
        )
        if body.config is not None:
            try:
                merged_cfg = notifier.merge_secrets(body.config, existing_cfg) if notifier else body.config
            except SecretReentryRequired as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        else:
            merged_cfg = existing_cfg

        await _validate_channel_destination(existing["channel_type"], merged_cfg)
        stored_cfg = (
            encrypt_channel_config(db.secret_box, existing["channel_type"], merged_cfg)
            if db.secret_box
            else merged_cfg
        )

        name = body.name.strip() if body.name is not None else existing["name"]
        enabled = (1 if body.enabled else 0) if body.enabled is not None else existing["enabled"]

        await conn.execute(
            """
            UPDATE notification_channels
            SET name = ?, config_json = ?, enabled = ?, updated_at = ?
            WHERE id = ?
            """,
            (name, json.dumps(stored_cfg), enabled, now, channel_id),
        )
        await conn.commit()
        sel = await conn.execute("SELECT * FROM notification_channels WHERE id = ?", (channel_id,))
        row = await sel.fetchone()

    await record_audit_from_request(
        request,
        action="channel.updated",
        category="config",
        target=row["name"],
        detail=f"Updated {existing['channel_type']} channel '{row['name']}'.",
    )
    return _row_to_channel(row, db)


@router.patch("/{channel_id}/toggle", response_model=ChannelOut, dependencies=[Depends(require_role("admin"))])
async def toggle_channel(channel_id: int, request: Request) -> ChannelOut:
    db = request.app.state.db
    now = utc_now_iso()
    async with db.connect() as conn:
        cur = await conn.execute("SELECT enabled FROM notification_channels WHERE id = ?", (channel_id,))
        row = await cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Notification channel not found.")
        new_val = 0 if row["enabled"] else 1
        await conn.execute(
            "UPDATE notification_channels SET enabled = ?, updated_at = ? WHERE id = ?",
            (new_val, now, channel_id),
        )
        await conn.commit()
        sel = await conn.execute("SELECT * FROM notification_channels WHERE id = ?", (channel_id,))
        updated = await sel.fetchone()

    await record_audit_from_request(
        request,
        action="channel.toggled",
        category="config",
        target=updated["name"],
        detail=f"{'Enabled' if new_val else 'Disabled'} channel '{updated['name']}'.",
    )
    return _row_to_channel(updated, db)


@router.delete("/{channel_id}", dependencies=[Depends(require_role("admin"))])
async def delete_channel(channel_id: int, request: Request) -> dict[str, str]:
    db = request.app.state.db
    async with db.connect() as conn:
        cur = await conn.execute("DELETE FROM notification_channels WHERE id = ?", (channel_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Notification channel not found.")
        await conn.commit()
    await record_audit_from_request(
        request,
        action="channel.deleted",
        category="config",
        target=f"channel:{channel_id}",
        detail=f"Deleted notification channel #{channel_id}.",
    )
    return {"status": "deleted"}


@router.post("/{channel_id}/test", dependencies=[Depends(require_role("admin"))])
async def test_channel(channel_id: int, request: Request) -> dict[str, Any]:
    db = request.app.state.db
    client = request.app.state.http_client
    async with db.connect() as conn:
        cur = await conn.execute("SELECT * FROM notification_channels WHERE id = ?", (channel_id,))
        row = await cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Notification channel not found.")

    notifier = get_notifier(row["channel_type"])
    if not notifier:
        raise HTTPException(status_code=400, detail=f"Unknown channel type '{row['channel_type']}'.")

    public_url = await db.get_setting("public_url", "http://localhost:8080")
    config = (
        decrypt_channel_config(db.secret_box, row["channel_type"], row["config_json"])
        if db.secret_box
        else json.loads(row["config_json"] or "{}")
    )
    result = await notifier.send_test(client, config, public_url)
    safe_detail = redact_secrets(result.detail)
    now = utc_now_iso()

    async with db.connect() as conn:
        await conn.execute(
            """
            UPDATE notification_channels
            SET last_test_at = ?, last_test_status = ?, last_test_error = ?, updated_at = ?
            WHERE id = ?
            """,
            (now, result.status, None if result.ok else safe_detail, now, channel_id),
        )
        await conn.execute(
            """
            INSERT INTO alert_history (
                cve_id, stage, channel_id, channel_name, channel_type,
                rule_names_json, status, detail, created_at
            ) VALUES (?, 'test', ?, ?, ?, '["Manual Test Alert"]', ?, ?, ?)
            """,
            ("CVE-2026-00001", channel_id, row["name"], row["channel_type"], result.status, safe_detail, now),
        )
        await conn.commit()

    return {
        "ok": result.ok,
        "status": result.status,
        "detail": safe_detail,
        "tested_at": now,
    }
