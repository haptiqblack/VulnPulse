"""Role-based access control helpers and FastAPI route dependencies."""

from __future__ import annotations

from fastapi import HTTPException, Request

ROLE_LEVELS: dict[str, int] = {
    "viewer": 1,
    "analyst": 2,
    "admin": 3,
}

VALID_ROLES: tuple[str, ...] = ("viewer", "analyst", "admin")


def has_role(current_role: str | None, min_role: str) -> bool:
    cur_lvl = ROLE_LEVELS.get((current_role or "").strip().lower(), 0)
    req_lvl = ROLE_LEVELS.get(min_role.strip().lower(), 99)
    return cur_lvl >= req_lvl


def require_role(min_role: str):
    """Return a FastAPI dependency enforcing at least `min_role` on authenticated requests."""
    req_norm = min_role.strip().lower()
    if req_norm not in ROLE_LEVELS:
        raise ValueError(f"Unknown RBAC role '{min_role}'")

    async def _role_guard(request: Request) -> None:
        cur_role = getattr(request.state, "role", None)
        if not has_role(cur_role, req_norm):
            raise HTTPException(
                status_code=403,
                detail=f"Requires '{req_norm}' role or higher.",
            )

    return _role_guard
