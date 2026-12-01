"""Shared SSRF & DNS-rebinding protection for all outbound HTTP / socket probes."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urljoin, urlsplit

import httpx


class SSRFBlockedError(ValueError):
    """Raised when a target URL or redirect hop resolves to a non-public address."""


_BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home",
    ".arpa",
)
_BLOCKED_EXACT_HOSTS = frozenset({
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
})


def is_public_ip(ip_str: str) -> bool:
    """Return True only if `ip_str` is a globally routable public IP address."""
    try:
        addr = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return bool(
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def validate_host(host: str, *, resolve_dns: bool = True) -> list[str]:
    """Validate that `host` is not a local/private literal or DNS-resolved non-public IP.

    Returns resolved public IP strings when `resolve_dns=True` (empty list if DNS lookup
    failed with gaierror, letting the caller handle NXDOMAIN normally).
    Raises `SSRFBlockedError` if the host is disallowed or resolves to any non-public IP.
    """
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        raise SSRFBlockedError("Empty host")

    bare = h.strip("[]")
    if bare in _BLOCKED_EXACT_HOSTS or any(bare.endswith(sfx) for sfx in _BLOCKED_HOST_SUFFIXES):
        raise SSRFBlockedError(f"Blocked internal host: {h}")

    # Literal IP check
    try:
        ipaddress.ip_address(bare)
    except ValueError:
        pass
    else:
        if not is_public_ip(bare):
            raise SSRFBlockedError(f"Blocked non-public literal IP: {bare}")
        return [bare]

    if not resolve_dns:
        return []

    try:
        infos = socket.getaddrinfo(bare, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return []
    except OSError as exc:
        raise SSRFBlockedError(f"DNS validation error for {h}: {exc}") from exc

    resolved: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        if not is_public_ip(ip_str):
            raise SSRFBlockedError(f"Host {h} resolves to non-public IP {ip_str}")
        if ip_str not in resolved:
            resolved.append(ip_str)
    return resolved


def validate_target_url(url: str, *, resolve_dns: bool = True) -> str:
    """Validate URL scheme (`http`/`https`) and host against SSRF / private IP targets."""
    raw = (url or "").strip()
    parts = urlsplit(raw)
    if parts.scheme.lower() not in ("http", "https"):
        raise SSRFBlockedError(f"Blocked URL scheme: {parts.scheme!r}")
    if not parts.hostname:
        raise SSRFBlockedError(f"Missing hostname in URL: {raw!r}")
    validate_host(parts.hostname, resolve_dns=resolve_dns)
    return raw


async def safe_async_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    max_redirects: int = 5,
    resolve_dns: bool = True,
    **kwargs,
) -> httpx.Response:
    """Execute an `httpx.AsyncClient` request with manual per-hop SSRF redirect validation.

    Forces `follow_redirects=False` on every hop and validates each `Location` target before
    following it.
    """
    current_url = validate_target_url(url, resolve_dns=resolve_dns)
    req_kwargs = dict(kwargs)
    req_kwargs["follow_redirects"] = False
    cur_method = method.upper()

    for _hop in range(max_redirects + 1):
        resp = await client.request(cur_method, current_url, **req_kwargs)
        if resp.status_code not in (301, 302, 303, 307, 308):
            return resp
        loc = resp.headers.get("location")
        if not loc:
            return resp
        next_url = urljoin(str(resp.url), loc.strip())
        current_url = validate_target_url(next_url, resolve_dns=resolve_dns)
        if resp.status_code in (301, 302, 303) and cur_method not in ("GET", "HEAD"):
            cur_method = "GET"
            req_kwargs.pop("content", None)
            req_kwargs.pop("data", None)
            req_kwargs.pop("json", None)
    return resp


async def safe_async_get(
    client: httpx.AsyncClient,
    url: str,
    *,
    max_redirects: int = 5,
    resolve_dns: bool = True,
    **kwargs,
) -> httpx.Response:
    """Convenience wrapper around `safe_async_request(..., 'GET', ...)`."""
    return await safe_async_request(
        client,
        "GET",
        url,
        max_redirects=max_redirects,
        resolve_dns=resolve_dns,
        **kwargs,
    )


def safe_sync_get(
    client: httpx.Client,
    url: str,
    *,
    max_redirects: int = 5,
    resolve_dns: bool = True,
    **kwargs,
) -> httpx.Response:
    """Synchronous `httpx.Client` GET with manual per-hop SSRF redirect validation."""
    current_url = validate_target_url(url, resolve_dns=resolve_dns)
    req_kwargs = dict(kwargs)
    req_kwargs["follow_redirects"] = False

    for _hop in range(max_redirects + 1):
        resp = client.get(current_url, **req_kwargs)
        if resp.status_code not in (301, 302, 303, 307, 308):
            return resp
        loc = resp.headers.get("location")
        if not loc:
            return resp
        next_url = urljoin(str(resp.url), loc.strip())
        current_url = validate_target_url(next_url, resolve_dns=resolve_dns)
    return resp
