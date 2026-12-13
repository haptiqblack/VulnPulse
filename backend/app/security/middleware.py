"""Security middleware enforcing auth, RBAC identity resolution, CSRF checks, body caps, and headers."""

from __future__ import annotations

from urllib.parse import urlsplit

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.security.sessions import SESSION_COOKIE_NAME, delete_session, get_session

UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

PUBLIC_API_ROUTES = {
    ("GET", "/api/health"),
    ("GET", "/api/auth/status"),
    ("POST", "/api/auth/login"),
    ("POST", "/api/auth/setup"),
}

FORCED_PW_CHANGE_ALLOWED = {
    ("GET", "/api/health"),
    ("GET", "/api/auth/status"),
    ("POST", "/api/auth/change-password"),
    ("POST", "/api/auth/logout"),
}

CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)


def _apply_security_headers(response, request: Request) -> None:  # type: ignore[no-untyped-def]
    response.headers.setdefault("Content-Security-Policy", CSP_HEADER)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    if request.url.scheme == "https":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")


class SecurityMiddleware(BaseHTTPMiddleware):
    """Single security gate for request limits, CSRF, session/RBAC identity, and HTTP headers."""

    async def dispatch(self, request: Request, call_next):  # type: ignore[no-untyped-def]
        cfg = request.app.state.config
        db = request.app.state.db
        path = request.url.path
        method = request.method.upper()

        is_api_or_docs = (
            path.startswith("/api/")
            or path.startswith("/docs/")
            or path.startswith("/redoc/")
            or path in {"/api", "/docs", "/redoc", "/openapi.json"}
        )

        # 1. Enforce max request body limit (Content-Length or streamed/chunked bodies)
        raw_cl = request.headers.get("content-length")
        if raw_cl:
            try:
                if int(raw_cl) > cfg.max_request_bytes:
                    resp = JSONResponse({"detail": "Request payload too large."}, status_code=413)
                    _apply_security_headers(resp, request)
                    return resp
            except ValueError:
                pass
        elif is_api_or_docs and method in UNSAFE_METHODS:
            buf = bytearray()
            async for chunk in request.stream():
                buf.extend(chunk)
                if len(buf) > cfg.max_request_bytes:
                    resp = JSONResponse({"detail": "Request payload too large."}, status_code=413)
                    _apply_security_headers(resp, request)
                    return resp
            request._body = bytes(buf)

        # 2. CSRF protection for unsafe API requests (both local and none auth modes)
        if is_api_or_docs and method in UNSAFE_METHODS:
            if request.headers.get("x-requested-with") != "VulnPulse":
                resp = JSONResponse({"detail": "Missing required X-Requested-With header."}, status_code=403)
                _apply_security_headers(resp, request)
                return resp

            origin = request.headers.get("origin")
            host = (request.headers.get("host") or "").lower()
            if origin:
                origin_netloc = urlsplit(origin).netloc.lower()
                if not host or origin_netloc != host:
                    resp = JSONResponse({"detail": "Cross-origin request rejected."}, status_code=403)
                    _apply_security_headers(resp, request)
                    return resp

        # 3. Authentication & Live RBAC Identity Resolution
        request.state.user = None
        request.state.user_id = None
        request.state.role = None
        request.state.display_name = ""
        request.state.must_change_password = False

        if cfg.auth_mode == "none":
            hdr_name = (cfg.trusted_user_header or "").strip()
            proxy_user = (request.headers.get(hdr_name) or "").strip()[:64] if hdr_name else ""
            eff_user = proxy_user or cfg.admin_username
            request.state.user = eff_user
            request.state.display_name = eff_user
            request.state.role = "admin"
        else:
            raw_cookie = request.cookies.get(SESSION_COOKIE_NAME)
            session = await get_session(db, raw_cookie)
            if session:
                async with db.connect() as conn:
                    if session.get("user_id") is not None:
                        u_cur = await conn.execute(
                            "SELECT * FROM users WHERE id = ?",
                            (int(session["user_id"]),),
                        )
                    else:
                        u_cur = await conn.execute(
                            "SELECT * FROM users WHERE lower(username) = lower(?)",
                            (session["username"],),
                        )
                    user_row = await u_cur.fetchone()

                if user_row and int(user_row["enabled"]) == 1:
                    request.state.user = user_row["username"]
                    request.state.user_id = int(user_row["id"])
                    request.state.role = user_row["role"]
                    request.state.display_name = user_row["display_name"] or user_row["username"]
                    request.state.must_change_password = bool(user_row["must_change_password"])
                else:
                    await delete_session(db, raw_cookie)

            if is_api_or_docs and (method, path) not in PUBLIC_API_ROUTES:
                if not request.state.user:
                    resp = JSONResponse({"detail": "Authentication required."}, status_code=401)
                    _apply_security_headers(resp, request)
                    return resp
                if request.state.must_change_password and (method, path) not in FORCED_PW_CHANGE_ALLOWED:
                    resp = JSONResponse(
                        {
                            "detail": "Password change required before continuing.",
                            "code": "password_change_required",
                        },
                        status_code=403,
                    )
                    _apply_security_headers(resp, request)
                    return resp

        response = await call_next(request)
        if path.startswith("/assets/"):
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        _apply_security_headers(response, request)
        return response
