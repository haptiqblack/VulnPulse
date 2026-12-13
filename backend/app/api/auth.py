"""Authentication, first-run setup, profile management, login rate-limiting, and user sessions."""

from __future__ import annotations

import base64
import binascii
import hmac
import math
import re
import time
from collections import defaultdict
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field

from app.database import utc_now_iso
from app.security.avatars import delete_user_avatar, save_user_avatar
from app.security.passwords import hash_password, verify_password
from app.security.sessions import (
    SESSION_COOKIE_NAME,
    create_session,
    delete_all_sessions,
    delete_session,
    list_sessions,
)
from app.services.audit import record_audit_from_request

router = APIRouter(prefix="/auth", tags=["auth"])

MAX_LOGIN_ATTEMPTS = 5
LOGIN_WINDOW_SECONDS = 15 * 60
_FAILED_LOGINS: dict[str, list[float]] = defaultdict(list)
_DUMMY_SCRYPT_HASH = "scrypt$16384$8$1$MDAwMDAwMDAwMDAwMDAwMA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{2,64}$")


def _client_ip(request: Request) -> str:
    return (request.client.host if request.client else "") or "unknown"


def _prune_attempts(ip: str, now: float) -> list[float]:
    cutoff = now - LOGIN_WINDOW_SECONDS
    if len(_FAILED_LOGINS) > 256:
        for stale_ip in list(_FAILED_LOGINS.keys()):
            kept = [ts for ts in _FAILED_LOGINS.get(stale_ip, []) if ts > cutoff]
            if kept:
                _FAILED_LOGINS[stale_ip] = kept
            else:
                _FAILED_LOGINS.pop(stale_ip, None)
    recent = [ts for ts in _FAILED_LOGINS.get(ip, []) if ts > cutoff]
    if recent:
        _FAILED_LOGINS[ip] = recent
    else:
        _FAILED_LOGINS.pop(ip, None)
    return recent


def _cookie_secure_flag(request: Request) -> bool:
    cfg = request.app.state.config
    if cfg.cookie_secure == "true":
        return True
    if cfg.cookie_secure == "false":
        return False
    return request.url.scheme == "https"


def _set_session_cookie(response: Response, request: Request, token: str) -> None:
    cfg = request.app.state.config
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=cfg.session_ttl_hours * 3600,
        httponly=True,
        samesite="strict",
        secure=_cookie_secure_flag(request),
        path="/",
    )


def _avatar_url_for(row: Any) -> str:
    ext = (row["avatar_ext"] or "").strip() if row else ""
    if not ext:
        return ""
    ver = (row["avatar_version"] or "").strip() or "1"
    return f"/api/users/{int(row['id'])}/avatar?v={ver}"


class SetupRequest(BaseModel):
    setup_token: str = Field(..., min_length=1)
    username: str = Field(default="admin", min_length=2, max_length=64)
    password: str = Field(..., min_length=12, max_length=256)


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=256)
    new_password: str = Field(..., min_length=12, max_length=256)


class ProfileUpdateRequest(BaseModel):
    display_name: str = Field(..., min_length=1, max_length=80)


class AvatarUploadRequest(BaseModel):
    image_base64: str = Field(..., min_length=16, max_length=1_500_000)


@router.get("/status")
async def auth_status(request: Request) -> dict[str, Any]:
    cfg = request.app.state.config
    db = request.app.state.db

    if cfg.auth_mode != "local":
        user = getattr(request.state, "user", None) or cfg.admin_username
        role = getattr(request.state, "role", None) or "admin"
        return {
            "auth_mode": cfg.auth_mode,
            "setup_required": False,
            "authenticated": True,
            "user_id": None,
            "username": user,
            "display_name": getattr(request.state, "display_name", "") or user,
            "role": role,
            "must_change_password": False,
            "has_avatar": False,
            "avatar_url": "",
            "secrets_encrypted": True,
            "secret_key_source": db.secret_box.key_source if db.secret_box else "env",
            "allow_private_targets": cfg.allow_private_targets,
        }

    async with db.connect() as conn:
        u_cur = await conn.execute("SELECT COUNT(*) FROM users")
        user_count = int((await u_cur.fetchone())[0] or 0)
        user_row = None
        user_id = getattr(request.state, "user_id", None)
        if user_id is not None:
            r_cur = await conn.execute("SELECT * FROM users WHERE id = ?", (int(user_id),))
            user_row = await r_cur.fetchone()

    setup_required = user_count == 0
    user = getattr(request.state, "user", None)
    is_authed = bool(user)
    role = getattr(request.state, "role", None) or ""

    payload: dict[str, Any] = {
        "auth_mode": cfg.auth_mode,
        "setup_required": setup_required,
        "authenticated": is_authed,
        "username": user or "",
        "secrets_encrypted": True,
    }
    if is_authed:
        payload["user_id"] = int(user_row["id"]) if user_row else user_id
        payload["display_name"] = (
            (user_row["display_name"] or user_row["username"]) if user_row else (getattr(request.state, "display_name", "") or user)
        )
        payload["role"] = role or (user_row["role"] if user_row else "viewer")
        payload["must_change_password"] = bool(
            user_row["must_change_password"] if user_row else getattr(request.state, "must_change_password", False)
        )
        payload["has_avatar"] = bool(user_row and user_row["avatar_ext"])
        payload["avatar_url"] = _avatar_url_for(user_row)
        if payload["role"] == "admin":
            payload["secret_key_source"] = db.secret_box.key_source if db.secret_box else "env"
            payload["allow_private_targets"] = cfg.allow_private_targets
    return payload


@router.post("/setup")
async def complete_setup(body: SetupRequest, request: Request, response: Response) -> dict[str, Any]:
    cfg = request.app.state.config
    db = request.app.state.db
    if cfg.auth_mode != "local":
        raise HTTPException(status_code=400, detail="Setup is only applicable when AUTH_MODE=local.")

    async with db.connect() as conn:
        u_cur = await conn.execute("SELECT COUNT(*) FROM users")
        user_count = int((await u_cur.fetchone())[0] or 0)
    if user_count > 0:
        raise HTTPException(status_code=409, detail="Admin account is already configured.")

    ip = _client_ip(request)
    now_mono = time.monotonic()
    recent = _prune_attempts(ip, now_mono)
    if len(recent) >= MAX_LOGIN_ATTEMPTS:
        retry_after = max(1, math.ceil(LOGIN_WINDOW_SECONDS - (now_mono - recent[0])))
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed setup attempts. Try again in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )

    expected_token = getattr(request.app.state, "setup_token", "") or ""
    if not expected_token or not hmac.compare_digest(body.setup_token.strip(), expected_token):
        _FAILED_LOGINS[ip].append(now_mono)
        await record_audit_from_request(
            request,
            action="auth.setup_failed",
            category="auth",
            target=body.username.strip() or "admin",
            detail="Invalid initial setup token attempt.",
            actor="anonymous",
        )
        raise HTTPException(status_code=403, detail="Invalid setup token.")
    _FAILED_LOGINS.pop(ip, None)

    username = (body.username or cfg.admin_username).strip()
    if not _USERNAME_RE.match(username):
        raise HTTPException(status_code=400, detail="Username must be 2-64 letters, digits, '.', '_' or '-'.")

    pw_hash = hash_password(body.password)
    now_iso = utc_now_iso()
    async with db.connect() as conn:
        ins = await conn.execute(
            """
            INSERT INTO users (
                username, display_name, password_hash, role, enabled,
                must_change_password, created_at, updated_at, last_login_at
            ) VALUES (?, ?, ?, 'admin', 1, 0, ?, ?, ?)
            """,
            (username, username, pw_hash, now_iso, now_iso, now_iso),
        )
        user_id = int(ins.lastrowid)
        await conn.commit()

    await db.set_setting("admin_username", username)
    await db.set_setting("admin_password_hash", pw_hash)
    request.app.state.setup_token = ""

    raw_token = await create_session(
        db,
        username=username,
        user_agent=request.headers.get("user-agent", ""),
        ttl_hours=cfg.session_ttl_hours,
        user_id=user_id,
    )
    _set_session_cookie(response, request, raw_token)
    await record_audit_from_request(
        request,
        action="auth.setup",
        category="auth",
        target=username,
        detail="Initial admin account created.",
        actor=username,
    )
    return {
        "status": "ok",
        "username": username,
        "display_name": username,
        "role": "admin",
        "must_change_password": False,
    }


@router.post("/login")
async def login(body: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
    cfg = request.app.state.config
    db = request.app.state.db
    if cfg.auth_mode != "local":
        return {
            "status": "ok",
            "username": cfg.admin_username,
            "display_name": cfg.admin_username,
            "role": "admin",
            "must_change_password": False,
        }

    ip = _client_ip(request)
    now_mono = time.monotonic()
    recent = _prune_attempts(ip, now_mono)
    if len(recent) >= MAX_LOGIN_ATTEMPTS:
        retry_after = max(1, math.ceil(LOGIN_WINDOW_SECONDS - (now_mono - recent[0])))
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed login attempts. Try again in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )

    cand_user = body.username.strip()
    async with db.connect() as conn:
        u_cur = await conn.execute(
            "SELECT * FROM users WHERE lower(username) = lower(?)",
            (cand_user,),
        )
        user_row = await u_cur.fetchone()

    stored_hash = user_row["password_hash"] if user_row else _DUMMY_SCRYPT_HASH
    pw_ok = verify_password(body.password, stored_hash)
    user_active = bool(user_row) and int(user_row["enabled"]) == 1

    if not (user_active and pw_ok):
        _FAILED_LOGINS[ip].append(now_mono)
        await record_audit_from_request(
            request,
            action="auth.login_failed",
            category="auth",
            target=cand_user or "unknown",
            detail="Failed login attempt.",
            actor=cand_user or "anonymous",
        )
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    _FAILED_LOGINS.pop(ip, None)
    now_iso = utc_now_iso()
    user_id = int(user_row["id"])
    username = str(user_row["username"])
    async with db.connect() as conn:
        await conn.execute(
            "UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?",
            (now_iso, now_iso, user_id),
        )
        await conn.commit()

    raw_token = await create_session(
        db,
        username=username,
        user_agent=request.headers.get("user-agent", ""),
        ttl_hours=cfg.session_ttl_hours,
        user_id=user_id,
    )
    _set_session_cookie(response, request, raw_token)
    await record_audit_from_request(
        request,
        action="auth.login",
        category="auth",
        target=username,
        detail="User signed in.",
        actor=username,
    )
    return {
        "status": "ok",
        "username": username,
        "display_name": user_row["display_name"] or username,
        "role": user_row["role"],
        "must_change_password": bool(user_row["must_change_password"]),
    }


@router.post("/logout")
async def logout(request: Request, response: Response) -> dict[str, str]:
    db = request.app.state.db
    raw_cookie = request.cookies.get(SESSION_COOKIE_NAME)
    await delete_session(db, raw_cookie)
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="strict",
        secure=_cookie_secure_flag(request),
    )
    await record_audit_from_request(
        request,
        action="auth.logout",
        category="auth",
        target="session",
        detail="User signed out.",
    )
    return {"status": "ok"}


@router.post("/change-password")
async def change_password(body: ChangePasswordRequest, request: Request) -> dict[str, str]:
    cfg = request.app.state.config
    db = request.app.state.db
    if cfg.auth_mode != "local":
        raise HTTPException(status_code=400, detail="Password management is disabled when AUTH_MODE=none.")

    user_id = getattr(request.state, "user_id", None)
    username = getattr(request.state, "user", None) or ""
    if user_id is None:
        raise HTTPException(status_code=401, detail="Authentication required.")

    async with db.connect() as conn:
        u_cur = await conn.execute("SELECT password_hash FROM users WHERE id = ?", (int(user_id),))
        user_row = await u_cur.fetchone()
        if not user_row or not verify_password(body.current_password, user_row["password_hash"]):
            raise HTTPException(status_code=403, detail="Current password is incorrect.")

        new_hash = hash_password(body.new_password)
        now_iso = utc_now_iso()
        await conn.execute(
            "UPDATE users SET password_hash = ?, must_change_password = 0, updated_at = ? WHERE id = ?",
            (new_hash, now_iso, int(user_id)),
        )
        await conn.commit()

    raw_cookie = request.cookies.get(SESSION_COOKIE_NAME)
    await delete_all_sessions(
        db,
        except_raw_token=raw_cookie,
        user_id=int(user_id),
        username=username,
    )
    await record_audit_from_request(
        request,
        action="auth.password_changed",
        category="auth",
        target=username,
        detail=f"Password updated for '{username}' and other sessions revoked.",
    )
    return {"status": "ok"}


@router.patch("/profile")
async def update_own_profile(body: ProfileUpdateRequest, request: Request) -> dict[str, Any]:
    cfg = request.app.state.config
    db = request.app.state.db
    if cfg.auth_mode != "local":
        raise HTTPException(status_code=400, detail="User profiles require AUTH_MODE=local.")

    user_id = getattr(request.state, "user_id", None)
    if user_id is None:
        raise HTTPException(status_code=401, detail="Authentication required.")

    clean_name = body.display_name.strip()
    if not clean_name:
        raise HTTPException(status_code=400, detail="Display name cannot be empty.")

    now_iso = utc_now_iso()
    async with db.connect() as conn:
        await conn.execute(
            "UPDATE users SET display_name = ?, updated_at = ? WHERE id = ?",
            (clean_name, now_iso, int(user_id)),
        )
        await conn.commit()
        cur = await conn.execute("SELECT * FROM users WHERE id = ?", (int(user_id),))
        row = await cur.fetchone()

    await record_audit_from_request(
        request,
        action="profile.updated",
        category="auth",
        target=row["username"],
        detail=f"Updated display name to '{clean_name}'.",
    )
    return {
        "status": "ok",
        "username": row["username"],
        "display_name": row["display_name"] or row["username"],
        "has_avatar": bool(row["avatar_ext"]),
        "avatar_url": _avatar_url_for(row),
    }


@router.post("/profile/avatar")
async def upload_own_avatar(body: AvatarUploadRequest, request: Request) -> dict[str, Any]:
    cfg = request.app.state.config
    db = request.app.state.db
    if cfg.auth_mode != "local":
        raise HTTPException(status_code=400, detail="User profiles require AUTH_MODE=local.")

    user_id = getattr(request.state, "user_id", None)
    if user_id is None:
        raise HTTPException(status_code=401, detail="Authentication required.")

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
        ext, mime, version = save_user_avatar(cfg.data_dir, int(user_id), raw_bytes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    now_iso = utc_now_iso()
    async with db.connect() as conn:
        await conn.execute(
            "UPDATE users SET avatar_ext = ?, avatar_version = ?, updated_at = ? WHERE id = ?",
            (ext, version, now_iso, int(user_id)),
        )
        await conn.commit()

    await record_audit_from_request(
        request,
        action="profile.avatar_updated",
        category="auth",
        target=getattr(request.state, "user", "") or f"user:{user_id}",
        detail=f"Uploaded profile picture ({mime}).",
    )
    return {
        "status": "ok",
        "content_type": mime,
        "has_avatar": True,
        "avatar_url": f"/api/users/{int(user_id)}/avatar?v={version}",
    }


@router.delete("/profile/avatar")
async def delete_own_avatar(request: Request) -> dict[str, Any]:
    cfg = request.app.state.config
    db = request.app.state.db
    if cfg.auth_mode != "local":
        raise HTTPException(status_code=400, detail="User profiles require AUTH_MODE=local.")

    user_id = getattr(request.state, "user_id", None)
    if user_id is None:
        raise HTTPException(status_code=401, detail="Authentication required.")

    removed = delete_user_avatar(cfg.data_dir, int(user_id))
    now_iso = utc_now_iso()
    async with db.connect() as conn:
        await conn.execute(
            "UPDATE users SET avatar_ext = '', avatar_version = '', updated_at = ? WHERE id = ?",
            (now_iso, int(user_id)),
        )
        await conn.commit()

    await record_audit_from_request(
        request,
        action="profile.avatar_removed",
        category="auth",
        target=getattr(request.state, "user", "") or f"user:{user_id}",
        detail="Removed profile picture.",
    )
    return {"status": "ok", "removed": removed, "has_avatar": False, "avatar_url": ""}


@router.get("/sessions")
async def get_active_sessions(request: Request) -> dict[str, Any]:
    cfg = request.app.state.config
    db = request.app.state.db
    if cfg.auth_mode != "local":
        return {"items": []}
    raw_cookie = request.cookies.get(SESSION_COOKIE_NAME)
    user_id = getattr(request.state, "user_id", None)
    username = getattr(request.state, "user", None)
    items = await list_sessions(db, current_raw_token=raw_cookie, user_id=user_id, username=username)
    return {"items": items}


@router.post("/sessions/revoke-others")
async def revoke_other_sessions(request: Request) -> dict[str, Any]:
    cfg = request.app.state.config
    db = request.app.state.db
    if cfg.auth_mode != "local":
        raise HTTPException(status_code=400, detail="Session management is disabled when AUTH_MODE=none.")
    raw_cookie = request.cookies.get(SESSION_COOKIE_NAME)
    user_id = getattr(request.state, "user_id", None)
    username = getattr(request.state, "user", None)
    revoked = await delete_all_sessions(
        db,
        except_raw_token=raw_cookie,
        user_id=user_id,
        username=username,
    )
    await record_audit_from_request(
        request,
        action="auth.sessions_revoked",
        category="auth",
        target=username or "sessions",
        detail=f"Revoked {revoked} other active session(s).",
    )
    return {"status": "ok", "revoked": revoked}
