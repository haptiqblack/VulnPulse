"""Server-side opaque session management stored in SQLite."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from app.database import Database

SESSION_COOKIE_NAME = "vp_session"


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


async def create_session(
    db: Database,
    username: str,
    user_agent: str = "",
    ttl_hours: int = 168,
    user_id: int | None = None,
) -> str:
    raw_token = secrets.token_urlsafe(32)
    token_h = hash_token(raw_token)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    expires = now + timedelta(hours=max(1, ttl_hours))
    now_iso = now.isoformat()
    exp_iso = expires.isoformat()

    async with db.connect() as conn:
        await conn.execute(
            """
            INSERT INTO sessions (token_hash, user_id, username, created_at, expires_at, last_seen_at, user_agent)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (token_h, user_id, username, now_iso, exp_iso, now_iso, (user_agent or "")[:200]),
        )
        await conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_iso,))
        await conn.commit()

    return raw_token


async def get_session(db: Database, raw_token: str | None) -> dict[str, Any] | None:
    if not raw_token or not raw_token.strip():
        return None
    token_h = hash_token(raw_token.strip())
    now = datetime.now(timezone.utc).replace(microsecond=0)
    now_iso = now.isoformat()

    async with db.connect() as conn:
        cur = await conn.execute(
            "SELECT * FROM sessions WHERE token_hash = ?",
            (token_h,),
        )
        row = await cur.fetchone()
        if not row:
            return None

        if row["expires_at"] <= now_iso:
            await conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_h,))
            await conn.commit()
            return None

        # Refresh last_seen_at at most every 5 minutes to minimize writes
        try:
            last_seen = datetime.fromisoformat(row["last_seen_at"])
            if (now - last_seen) >= timedelta(minutes=5):
                await conn.execute(
                    "UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?",
                    (now_iso, token_h),
                )
                await conn.commit()
        except ValueError:
            pass

        return dict(row)


async def delete_session(db: Database, raw_token: str | None) -> None:
    if not raw_token:
        return
    token_h = hash_token(raw_token.strip())
    async with db.connect() as conn:
        await conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_h,))
        await conn.commit()


async def list_sessions(
    db: Database,
    current_raw_token: str | None = None,
    *,
    user_id: int | None = None,
    username: str | None = None,
) -> list[dict[str, Any]]:
    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    current_hash = hash_token(current_raw_token.strip()) if current_raw_token and current_raw_token.strip() else ""
    clauses: list[str] = []
    params: list[Any] = []
    if user_id is not None and username:
        clauses.append("(user_id = ? OR (user_id IS NULL AND lower(username) = lower(?)))")
        params.extend([int(user_id), username])
    elif user_id is not None:
        clauses.append("user_id = ?")
        params.append(int(user_id))
    elif username:
        clauses.append("lower(username) = lower(?)")
        params.append(username)

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

    async with db.connect() as conn:
        await conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_iso,))
        await conn.commit()
        cur = await conn.execute(
            f"""
            SELECT token_hash, user_id, username, created_at, expires_at, last_seen_at, user_agent
            FROM sessions
            {where_sql}
            ORDER BY last_seen_at DESC, created_at DESC
            """,
            params,
        )
        rows = await cur.fetchall()

    items: list[dict[str, Any]] = []
    for row in rows:
        th = str(row["token_hash"] or "")
        is_current = bool(current_hash) and hmac.compare_digest(th, current_hash)
        items.append(
            {
                "id_prefix": th[:8],
                "username": row["username"],
                "user_agent": row["user_agent"] or "",
                "created_at": row["created_at"],
                "last_seen_at": row["last_seen_at"],
                "expires_at": row["expires_at"],
                "is_current": is_current,
            }
        )
    return items


async def count_sessions_by_user(db: Database) -> dict[int, int]:
    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    async with db.connect() as conn:
        await conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_iso,))
        await conn.commit()
        cur = await conn.execute(
            "SELECT user_id, COUNT(*) AS cnt FROM sessions WHERE user_id IS NOT NULL GROUP BY user_id"
        )
        return {int(r["user_id"]): int(r["cnt"] or 0) for r in await cur.fetchall()}


async def delete_all_sessions(
    db: Database,
    except_raw_token: str | None = None,
    *,
    user_id: int | None = None,
    username: str | None = None,
) -> int:
    clauses: list[str] = []
    params: list[Any] = []
    if except_raw_token and except_raw_token.strip():
        clauses.append("token_hash != ?")
        params.append(hash_token(except_raw_token.strip()))
    if user_id is not None and username:
        clauses.append("(user_id = ? OR (user_id IS NULL AND lower(username) = lower(?)))")
        params.extend([int(user_id), username])
    elif user_id is not None:
        clauses.append("user_id = ?")
        params.append(int(user_id))
    elif username:
        clauses.append("lower(username) = lower(?)")
        params.append(username)

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    async with db.connect() as conn:
        cur = await conn.execute(f"DELETE FROM sessions {where_sql}", params)
        revoked = int(cur.rowcount or 0)
        await conn.commit()
    return revoked
