"""Multi-user management and avatar serving endpoints."""

from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from app.database import utc_now_iso
from app.models import UserRole
from app.security.avatars import delete_user_avatar, read_user_avatar
from app.security.passwords import hash_password
from app.security.rbac import require_role
from app.security.sessions import SESSION_COOKIE_NAME, count_sessions_by_user, delete_all_sessions
from app.services.audit import record_audit_from_request

router = APIRouter(prefix="/users", tags=["users"])

_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{2,64}$")


def _row_to_user_out(row: Any, active_sessions: int = 0) -> dict[str, Any]:
    ext = (row["avatar_ext"] or "").strip()
    ver = (row["avatar_version"] or "").strip() or "1"
    uid = int(row["id"])
    return {
        "id": uid,
        "username": row["username"],
        "display_name": row["display_name"] or row["username"],
        "role": row["role"],
        "enabled": bool(row["enabled"]),
        "must_change_password": bool(row["must_change_password"]),
        "has_avatar": bool(ext),
        "avatar_url": f"/api/users/{uid}/avatar?v={ver}" if ext else "",
        "active_sessions": active_sessions,
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "last_login_at": row["last_login_at"] or "",
    }


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    display_name: str = Field(default="", max_length=80)
    role: UserRole = "analyst"
    password: str = Field(..., min_length=12, max_length=256)
    must_change_password: bool = True


class UserUpdateRequest(BaseModel):
    display_name: str | None = Field(default=None, min_length=1, max_length=80)
    role: UserRole | None = None
    enabled: bool | None = None


class UserResetPasswordRequest(BaseModel):
    new_password: str = Field(..., min_length=12, max_length=256)
    must_change_password: bool = True


@router.get("/{user_id}/avatar")
async def get_user_avatar(user_id: int, request: Request) -> Response:
    db = request.app.state.db
    cfg = request.app.state.config
    async with db.connect() as conn:
        cur = await conn.execute(
            "SELECT id, avatar_ext FROM users WHERE id = ?",
            (int(user_id),),
        )
        row = await cur.fetchone()
    if not row or not row["avatar_ext"]:
        raise HTTPException(status_code=404, detail="User avatar not found.")

    found = read_user_avatar(cfg.data_dir, int(user_id), str(row["avatar_ext"]))
    if not found:
        raise HTTPException(status_code=404, detail="User avatar file not found.")
    raw, mime = found
    return Response(
        content=raw,
        media_type=mime,
        headers={
            "Cache-Control": "private, max-age=3600",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'",
        },
    )


@router.get("", dependencies=[Depends(require_role("admin"))])
async def list_users(request: Request) -> dict[str, Any]:
    db = request.app.state.db
    session_counts = await count_sessions_by_user(db)
    async with db.connect() as conn:
        cur = await conn.execute("SELECT * FROM users ORDER BY id ASC")
        rows = await cur.fetchall()
    return {
        "items": [_row_to_user_out(r, active_sessions=session_counts.get(int(r["id"]), 0)) for r in rows],
    }


@router.post("", status_code=201, dependencies=[Depends(require_role("admin"))])
async def create_user(body: UserCreateRequest, request: Request) -> dict[str, Any]:
    db = request.app.state.db
    username = body.username.strip()
    if not _USERNAME_RE.match(username):
        raise HTTPException(status_code=400, detail="Username must be 2-64 letters, digits, '.', '_' or '-'.")
    display_name = (body.display_name or "").strip() or username
    pw_hash = hash_password(body.password)
    now = utc_now_iso()

    async with db.connect() as conn:
        dup_cur = await conn.execute("SELECT id FROM users WHERE lower(username) = lower(?)", (username,))
        if await dup_cur.fetchone():
            raise HTTPException(status_code=409, detail=f"Username '{username}' already exists.")

        ins = await conn.execute(
            """
            INSERT INTO users (
                username, display_name, password_hash, role, enabled,
                must_change_password, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 1, ?, ?, ?)
            """,
            (username, display_name, pw_hash, body.role, 1 if body.must_change_password else 0, now, now),
        )
        new_id = int(ins.lastrowid)
        await conn.commit()
        sel = await conn.execute("SELECT * FROM users WHERE id = ?", (new_id,))
        row = await sel.fetchone()

    await record_audit_from_request(
        request,
        action="user.created",
        category="auth",
        target=username,
        detail=f"Created user '{username}' with role '{body.role}'.",
    )
    return _row_to_user_out(row, active_sessions=0)


@router.patch("/{user_id}", dependencies=[Depends(require_role("admin"))])
async def update_user(user_id: int, body: UserUpdateRequest, request: Request) -> dict[str, Any]:
    db = request.app.state.db
    actor_id = getattr(request.state, "user_id", None)
    now = utc_now_iso()

    async with db.connect() as conn:
        cur = await conn.execute("SELECT * FROM users WHERE id = ?", (int(user_id),))
        existing = await cur.fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="User not found.")

        next_display = (
            body.display_name.strip() if body.display_name is not None else (existing["display_name"] or existing["username"])
        )
        if not next_display:
            raise HTTPException(status_code=400, detail="Display name cannot be empty.")

        next_role = body.role if body.role is not None else existing["role"]
        next_enabled = body.enabled if body.enabled is not None else bool(existing["enabled"])

        if actor_id is not None and int(actor_id) == int(user_id):
            if not next_enabled:
                raise HTTPException(status_code=400, detail="You cannot disable your own account.")
            if next_role != "admin":
                raise HTTPException(status_code=400, detail="You cannot demote your own admin role.")

        was_active_admin = existing["role"] == "admin" and int(existing["enabled"]) == 1
        stays_active_admin = next_role == "admin" and next_enabled
        if was_active_admin and not stays_active_admin:
            adm_cur = await conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin' AND enabled = 1")
            active_admins = int((await adm_cur.fetchone())[0] or 0)
            if active_admins <= 1:
                raise HTTPException(status_code=400, detail="Cannot remove or disable the last active admin.")

        await conn.execute(
            """
            UPDATE users
            SET display_name = ?, role = ?, enabled = ?, updated_at = ?
            WHERE id = ?
            """,
            (next_display, next_role, 1 if next_enabled else 0, now, int(user_id)),
        )
        await conn.commit()
        sel = await conn.execute("SELECT * FROM users WHERE id = ?", (int(user_id),))
        updated = await sel.fetchone()

    if not next_enabled:
        await delete_all_sessions(db, user_id=int(user_id), username=existing["username"])

    session_counts = await count_sessions_by_user(db)
    await record_audit_from_request(
        request,
        action="user.updated",
        category="auth",
        target=updated["username"],
        detail=f"Updated user '{updated['username']}': role={next_role}, enabled={next_enabled}.",
    )
    return _row_to_user_out(updated, active_sessions=session_counts.get(int(user_id), 0))


@router.post("/{user_id}/reset-password", dependencies=[Depends(require_role("admin"))])
async def reset_user_password(
    user_id: int,
    body: UserResetPasswordRequest,
    request: Request,
) -> dict[str, Any]:
    db = request.app.state.db
    actor_id = getattr(request.state, "user_id", None)
    now = utc_now_iso()

    async with db.connect() as conn:
        cur = await conn.execute("SELECT id, username FROM users WHERE id = ?", (int(user_id),))
        row = await cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="User not found.")

        pw_hash = hash_password(body.new_password)
        await conn.execute(
            """
            UPDATE users
            SET password_hash = ?, must_change_password = ?, updated_at = ?
            WHERE id = ?
            """,
            (pw_hash, 1 if body.must_change_password else 0, now, int(user_id)),
        )
        await conn.commit()

    except_cookie = (
        request.cookies.get(SESSION_COOKIE_NAME)
        if actor_id is not None and int(actor_id) == int(user_id)
        else None
    )
    revoked = await delete_all_sessions(
        db,
        except_raw_token=except_cookie,
        user_id=int(user_id),
        username=row["username"],
    )
    await record_audit_from_request(
        request,
        action="user.password_reset",
        category="auth",
        target=row["username"],
        detail=f"Admin reset password for '{row['username']}' and revoked {revoked} session(s).",
    )
    return {"status": "ok", "revoked_sessions": revoked}


@router.post("/{user_id}/revoke-sessions", dependencies=[Depends(require_role("admin"))])
async def revoke_user_sessions(user_id: int, request: Request) -> dict[str, Any]:
    db = request.app.state.db
    actor_id = getattr(request.state, "user_id", None)

    async with db.connect() as conn:
        cur = await conn.execute("SELECT id, username FROM users WHERE id = ?", (int(user_id),))
        row = await cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="User not found.")

    except_cookie = (
        request.cookies.get(SESSION_COOKIE_NAME)
        if actor_id is not None and int(actor_id) == int(user_id)
        else None
    )
    revoked = await delete_all_sessions(
        db,
        except_raw_token=except_cookie,
        user_id=int(user_id),
        username=row["username"],
    )
    await record_audit_from_request(
        request,
        action="user.sessions_revoked",
        category="auth",
        target=row["username"],
        detail=f"Revoked {revoked} session(s) for '{row['username']}'.",
    )
    return {"status": "ok", "revoked": revoked}


@router.delete("/{user_id}", dependencies=[Depends(require_role("admin"))])
async def delete_user(user_id: int, request: Request) -> dict[str, str]:
    db = request.app.state.db
    cfg = request.app.state.config
    actor_id = getattr(request.state, "user_id", None)

    if actor_id is not None and int(actor_id) == int(user_id):
        raise HTTPException(status_code=400, detail="You cannot delete your own account.")

    async with db.connect() as conn:
        cur = await conn.execute("SELECT id, username, role, enabled FROM users WHERE id = ?", (int(user_id),))
        existing = await cur.fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="User not found.")

        if existing["role"] == "admin" and int(existing["enabled"]) == 1:
            adm_cur = await conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin' AND enabled = 1")
            active_admins = int((await adm_cur.fetchone())[0] or 0)
            if active_admins <= 1:
                raise HTTPException(status_code=400, detail="Cannot delete the last active admin.")

        await conn.execute("DELETE FROM users WHERE id = ?", (int(user_id),))
        await conn.commit()

    delete_user_avatar(cfg.data_dir, int(user_id))
    await delete_all_sessions(db, user_id=int(user_id), username=existing["username"])
    await record_audit_from_request(
        request,
        action="user.deleted",
        category="auth",
        target=existing["username"],
        detail=f"Deleted user '{existing['username']}'.",
    )
    return {"status": "deleted"}
