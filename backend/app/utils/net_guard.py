"""Outbound SSRF protection for HTTP/HTTPS URLs and SMTP hosts."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from urllib.parse import urlsplit

import httpx

ALLOW_PRIVATE: bool = False


class BlockedDestinationError(httpx.RequestError):
    """Raised when an outbound destination fails SSRF safety validation."""


def configure(allow_private: bool) -> None:
    global ALLOW_PRIVATE
    ALLOW_PRIVATE = bool(allow_private)


_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_ZERO_NET = ipaddress.ip_network("0.0.0.0/8")
_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")


def is_ip_allowed(ip: ipaddress._BaseAddress, allow_private: bool) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return is_ip_allowed(ip.ipv4_mapped, allow_private)
        if ip.sixtofour is not None:
            return is_ip_allowed(ip.sixtofour, allow_private)
        if ip.teredo is not None:
            server_ip, client_ip = ip.teredo
            return is_ip_allowed(server_ip, allow_private) and is_ip_allowed(client_ip, allow_private)
        if ip in _NAT64_NET:
            embedded_v4 = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            return is_ip_allowed(embedded_v4, allow_private)

    if (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
    ):
        return False

    if isinstance(ip, ipaddress.IPv4Address) and (ip in _CGNAT_NET or ip in _ZERO_NET):
        return False

    if ip.is_private and not allow_private:
        return False

    return True


async def _resolve(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and isinstance(sockaddr, tuple):
            ips.append(sockaddr[0])
    return ips


def _validate_host_string(host: str) -> str:
    cleaned = (host or "").strip().rstrip(".").lower()
    if not cleaned:
        raise BlockedDestinationError("Blocked destination: address is not allowed")
    if cleaned == "localhost" or cleaned.endswith(".localhost"):
        raise BlockedDestinationError("Blocked destination: address is not allowed")
    return cleaned


def _check_resolved_ips(ips: list[str], *, allow_private: bool | None = None) -> None:
    effective_private = ALLOW_PRIVATE if allow_private is None else bool(allow_private)
    if not ips:
        raise BlockedDestinationError("Could not resolve destination host")
    for raw_ip in ips:
        ip_str = raw_ip.split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise BlockedDestinationError("Blocked destination: address is not allowed") from exc
        if not is_ip_allowed(ip_obj, effective_private):
            raise BlockedDestinationError("Blocked destination: address is not allowed")


async def assert_safe_url(url: str, *, allow_private: bool | None = None) -> None:
    effective_private = ALLOW_PRIVATE if allow_private is None else bool(allow_private)
    try:
        parsed = urlsplit((url or "").strip())
    except ValueError as exc:
        raise BlockedDestinationError("Blocked destination: invalid URL") from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise BlockedDestinationError("Blocked destination: only http/https URLs are allowed")
    if parsed.username is not None or parsed.password is not None:
        raise BlockedDestinationError("Blocked destination: embedded credentials in URL are not allowed")

    host = parsed.hostname
    if not host:
        raise BlockedDestinationError("Blocked destination: missing hostname")

    cleaned_host = _validate_host_string(host)
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise BlockedDestinationError("Blocked destination: invalid port") from exc

    try:
        ip_obj = ipaddress.ip_address(cleaned_host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if not is_ip_allowed(ip_obj, effective_private):
            raise BlockedDestinationError("Blocked destination: address is not allowed")
        return

    try:
        ips = await _resolve(cleaned_host, port)
    except BlockedDestinationError:
        raise
    except Exception as exc:
        raise BlockedDestinationError("Could not resolve destination host") from exc

    _check_resolved_ips(ips, allow_private=effective_private)


def assert_safe_host_sync(host: str, port: int = 587) -> None:
    cleaned_host = _validate_host_string(host)
    try:
        ip_obj = ipaddress.ip_address(cleaned_host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if not is_ip_allowed(ip_obj, ALLOW_PRIVATE):
            raise BlockedDestinationError("Blocked destination: address is not allowed")
        return

    try:
        infos = socket.getaddrinfo(cleaned_host, port, type=socket.SOCK_STREAM)
        ips = [info[4][0] for info in infos if info[4]]
    except Exception as exc:
        raise BlockedDestinationError("Could not resolve destination host") from exc

    _check_resolved_ips(ips)


async def guard_request_hook(request: httpx.Request) -> None:
    ext_allow = request.extensions.get("vp_allow_private") if request.extensions else None
    try:
        await assert_safe_url(str(request.url), allow_private=ext_allow)
    except BlockedDestinationError as exc:
        raise BlockedDestinationError(str(exc), request=request) from exc
