"""Official vendor logo discovery, magic-byte validation, and disk caching."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import time
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import httpx

from app.pollers.http_client import get_limited

logger = logging.getLogger("vulnpulse.icons")

BUNDLED_ICONS_DIR = Path(__file__).resolve().parent.parent / "assets" / "vendor_icons"

HTML_MAX_BYTES = 1024 * 1024
ICON_MAX_BYTES = 512 * 1024
CUSTOM_UPLOAD_MAX_BYTES = 256 * 1024
CACHE_TTL_SECONDS = 30 * 24 * 3600
NEGATIVE_TTL_SECONDS = 24 * 3600

_HOST_LOCKS: dict[str, asyncio.Lock] = {}

CUSTOM_EXTS = (
    (".png", "image/png"),
    (".jpg", "image/jpeg"),
    (".jpeg", "image/jpeg"),
    (".webp", "image/webp"),
    (".ico", "image/x-icon"),
)

_ALLOWED_UPLOAD_MIMES = {
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/webp": ".webp",
    "image/x-icon": ".ico",
}


def detect_image_mime(data: bytes) -> str | None:
    """Identify safe raster/icon image MIME type strictly from magic bytes."""
    if not data or len(data) < 6:
        return None
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\x00\x00\x01\x00"):
        return "image/x-icon"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


class _IconLinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.candidates: list[tuple[int, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "link":
            return
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs if k}
        rel = attr_map.get("rel", "").lower()
        href = attr_map.get("href", "")
        mime = attr_map.get("type", "").lower()
        sizes = attr_map.get("sizes", "").lower()

        if not href or "svg" in mime or href.lower().split("?", 1)[0].endswith(".svg"):
            return

        rel_tokens = set(rel.split())
        if "apple-touch-icon" in rel_tokens or "apple-touch-icon-precomposed" in rel_tokens:
            self.candidates.append((3, href))
        elif "icon" in rel_tokens:
            score = 1
            for part in sizes.split():
                if "x" in part:
                    try:
                        w = int(part.split("x", 1)[0])
                        if w >= 96:
                            score = 2
                    except ValueError:
                        pass
            self.candidates.append((score, href))


def _sanitize_host(url: str) -> str:
    try:
        parsed = urlsplit((url or "").strip())
        host = (parsed.hostname or "").strip().lower()
        return host
    except ValueError:
        return ""


def _origin_for_url(url: str) -> str:
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower() if parsed.scheme else "https"
    host = parsed.hostname or ""
    if parsed.port:
        return f"{scheme}://{host}:{parsed.port}"
    return f"{scheme}://{host}"


def _find_custom_override(data_dir: Path, host: str) -> tuple[bytes, str] | None:
    custom_dir = data_dir / "icons" / "custom"
    if not custom_dir.is_dir():
        return None
    safe_host = host.replace("..", "").replace("/", "").replace("\\", "")
    for ext, mime in CUSTOM_EXTS:
        candidate = custom_dir / f"{safe_host}{ext}"
        if candidate.is_file():
            raw = candidate.read_bytes()
            detected = detect_image_mime(raw)
            return (raw, detected or mime)
    return None


def _find_bundled_icon(host: str) -> tuple[bytes, str] | None:
    if not BUNDLED_ICONS_DIR.is_dir():
        return None
    safe_host = host.replace("..", "").replace("/", "").replace("\\", "")
    for ext, mime in CUSTOM_EXTS:
        candidate = BUNDLED_ICONS_DIR / f"{safe_host}{ext}"
        if candidate.is_file():
            raw = candidate.read_bytes()
            detected = detect_image_mime(raw)
            return (raw, detected or mime)
    return None


def _find_feed_custom_override(data_dir: Path, feed_id: int) -> tuple[bytes, str] | None:
    custom_dir = data_dir / "icons" / "custom"
    if not custom_dir.is_dir():
        return None
    fid = int(feed_id)
    for ext, mime in CUSTOM_EXTS:
        candidate = custom_dir / f"feed_{fid}{ext}"
        if candidate.is_file():
            raw = candidate.read_bytes()
            detected = detect_image_mime(raw)
            if detected:
                return (raw, detected)
            return (raw, mime)
    return None


def has_custom_feed_icon(data_dir: Path, feed_id: int) -> bool:
    return bool(get_custom_feed_icon_version(data_dir, feed_id))


def get_custom_feed_icon_version(data_dir: Path, feed_id: int) -> str:
    custom_dir = data_dir / "icons" / "custom"
    if not custom_dir.is_dir():
        return ""
    fid = int(feed_id)
    for ext, _ in CUSTOM_EXTS:
        candidate = custom_dir / f"feed_{fid}{ext}"
        if candidate.is_file():
            try:
                return f"c{candidate.stat().st_mtime_ns}"
            except OSError:
                return "custom"
    return ""


def save_custom_feed_icon(data_dir: Path, feed_id: int, raw_bytes: bytes) -> str:
    """Validate magic bytes & size and persist a per-feed custom logo override."""
    if not raw_bytes:
        raise ValueError("Uploaded image file is empty.")
    if len(raw_bytes) > CUSTOM_UPLOAD_MAX_BYTES:
        raise ValueError("Image exceeds 256 KB maximum upload size.")
    mime = detect_image_mime(raw_bytes)
    ext = _ALLOWED_UPLOAD_MIMES.get(mime or "")
    if not mime or not ext:
        raise ValueError("Unsupported image format. Please upload a PNG, JPG, WEBP, or ICO file.")

    delete_custom_feed_icon(data_dir, feed_id)
    custom_dir = data_dir / "icons" / "custom"
    custom_dir.mkdir(parents=True, exist_ok=True)
    target = custom_dir / f"feed_{int(feed_id)}{ext}"
    target.write_bytes(raw_bytes)
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    return mime


def delete_custom_feed_icon(data_dir: Path, feed_id: int) -> bool:
    custom_dir = data_dir / "icons" / "custom"
    if not custom_dir.is_dir():
        return False
    fid = int(feed_id)
    removed = False
    for ext, _ in CUSTOM_EXTS:
        candidate = custom_dir / f"feed_{fid}{ext}"
        if candidate.is_file():
            candidate.unlink()
            removed = True
    return removed


async def _fetch_candidate_icon(client: httpx.AsyncClient, icon_url: str) -> tuple[bytes, str] | None:
    try:
        resp = await get_limited(client, icon_url, max_bytes=ICON_MAX_BYTES, allow_private=False)
        if resp.status_code != 200:
            return None
        mime = detect_image_mime(resp.content)
        if not mime:
            return None
        return resp.content, mime
    except Exception:
        return None


async def fetch_vendor_icon(
    client: httpx.AsyncClient,
    data_dir: Path,
    feed_url: str,
    feed_id: int | None = None,
) -> tuple[bytes, str] | None:
    """Return cached or freshly fetched official site icon bytes + MIME type."""
    if feed_id is not None:
        feed_override = _find_feed_custom_override(data_dir, feed_id)
        if feed_override:
            return feed_override

    host = _sanitize_host(feed_url)
    if not host:
        return None

    override = _find_custom_override(data_dir, host)
    if override:
        return override

    bundled = _find_bundled_icon(host)
    if bundled:
        return bundled

    cache_dir = data_dir / "icons" / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha1(host.encode("utf-8")).hexdigest()
    bin_path = cache_dir / f"{digest}.bin"
    meta_path = cache_dir / f"{digest}.json"

    lock = _HOST_LOCKS.setdefault(host, asyncio.Lock())
    async with lock:
        override = _find_custom_override(data_dir, host)
        if override:
            return override

        now = time.time()
        if meta_path.is_file():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                fetched_at = float(meta.get("fetched_at") or 0)
                if meta.get("missing"):
                    if (now - fetched_at) < NEGATIVE_TTL_SECONDS:
                        return None
                elif bin_path.is_file() and (now - fetched_at) < CACHE_TTL_SECONDS:
                    raw = bin_path.read_bytes()
                    mime = detect_image_mime(raw) or meta.get("content_type")
                    if mime:
                        return raw, mime
            except Exception:
                pass

        origin = _origin_for_url(feed_url)
        final_origin = origin
        candidates: list[str] = []
        try:
            home_resp = await get_limited(
                client,
                f"{origin}/",
                max_bytes=HTML_MAX_BYTES,
                allow_private=False,
                headers={"Accept": "text/html,application/xhtml+xml"},
            )
            if home_resp.url:
                final_origin = _origin_for_url(str(home_resp.url))
            if home_resp.status_code == 200:
                parser = _IconLinkParser()
                parser.feed(home_resp.text)
                base_url = str(home_resp.url or f"{origin}/")
                sorted_links = sorted(parser.candidates, key=lambda c: c[0], reverse=True)
                for _, href in sorted_links:
                    resolved = urljoin(base_url, href)
                    if resolved not in candidates:
                        candidates.append(resolved)
        except Exception:
            pass

        for orig in (final_origin, origin):
            for fallback_path in ("/apple-touch-icon.png", "/favicon.ico"):
                fb_url = f"{orig}{fallback_path}"
                if fb_url not in candidates:
                    candidates.append(fb_url)

        for cand_url in candidates[:8]:
            result = await _fetch_candidate_icon(client, cand_url)
            if result:
                raw_bytes, mime = result
                bin_path.write_bytes(raw_bytes)
                meta_path.write_text(
                    json.dumps({"content_type": mime, "fetched_at": now, "missing": False}),
                    encoding="utf-8",
                )
                return raw_bytes, mime

        meta_path.write_text(
            json.dumps({"content_type": "", "fetched_at": now, "missing": True}),
            encoding="utf-8",
        )
        return None
