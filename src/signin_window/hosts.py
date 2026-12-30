"""Keeping a sign-in window on the site: which pages it may show and which hosts its browser may resolve.

A sign-in window shows a real browser to a person; it must not become a general browser. Two layers, both needed:

- ``allowed(url, hosts)``: a route check for every request the browser makes (Playwright's ``context.route``):
  only https (or the schemes you name), only these hosts and their subdomains. ``top_level(request)`` tells the
  pages a person sees (their address) from what those pages load, when the two get different hosts.
- ``host_resolver_rules(hosts)``: a Chromium flag making every other host resolve to nothing, so a redirect
  (which a route check sees only as its first URL) cannot reach anywhere else either. A proxy's own host stays
  resolvable (``proxy_hosts``).
"""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import urlsplit

PROXY_VARIABLES = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
_DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _has_control(value: str) -> bool:
    return any(ord(char) < 32 or ord(char) == 127 for char in value)


def _has_control_or_whitespace(value: str) -> bool:
    return any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value)


def _valid_resolver_host(host: str) -> bool:
    if not host or len(host) > 253 or "%" in host or _has_control_or_whitespace(host):
        return False
    if ":" in host:
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return False
        return True
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        pass
    labels = host.split(".")
    if labels[-1].isdigit():
        return False
    return all(_DNS_LABEL.fullmatch(label) for label in labels)


def normalize_origin(url: str) -> str:
    """Canonical ``scheme://host[:port]`` origin for http/https URLs, or ``""`` if invalid."""
    if not isinstance(url, str) or not url or _has_control_or_whitespace(url):
        return ""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return ""
    if (
        parts.scheme not in {"http", "https"}
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
    ):
        return ""
    host = parts.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    suffix = "" if port is None or (parts.scheme, port) in {("http", 80), ("https", 443)} else f":{port}"
    return f"{parts.scheme}://{host}{suffix}"


def host_matches(host: str, parent: str) -> bool:
    """Whether ``host`` is ``parent`` or one of its subdomains (case and a trailing dot ignored)."""
    host, parent = host.lower().rstrip("."), parent.lower().strip(".")
    return bool(parent) and (host == parent or host.endswith("." + parent))


def allowed(url: str, hosts: Iterable[str], schemes: Iterable[str] = ("https",)) -> bool:
    """Whether the window may request ``url``: one of ``schemes``, on one of ``hosts`` or their subdomains."""
    parts = urlsplit(url)
    if parts.scheme not in tuple(schemes) or parts.username or parts.password:
        return False
    host = parts.hostname or ""
    return any(host_matches(host, parent) for parent in hosts)


def top_level(request: Any) -> bool:
    """Whether a Playwright request loads a page's own document, the address the person sees, rather than a frame's
    or a resource. A popup's first page counts: Playwright has no frame for it yet and raises when asked."""
    if not request.is_navigation_request():
        return False
    try:
        frame = request.frame
    except Exception:  # Playwright's "Frame for this navigation request is not available": a popup's first page
        return True
    return frame.parent_frame is None


def proxy_hosts(env: Mapping[str, str] | None = None) -> list[str]:
    """The hosts of the proxies the environment names (they must still resolve)."""
    env = os.environ if env is None else env
    found: list[str] = []
    for name in PROXY_VARIABLES:
        raw = env.get(name, "")
        if not raw or _has_control(raw):
            continue
        value = raw.strip(" ")
        if not value or _has_control_or_whitespace(value) or "," in value or ";" in value:
            continue
        try:
            parts = urlsplit(value if "://" in value else f"//{value}")
            _ = parts.port
        except ValueError:
            continue
        host = (parts.hostname or "").strip(".").lower()
        if not _valid_resolver_host(host):
            continue
        if host not in found:
            found.append(host)
    return found


def host_resolver_rules(hosts: Iterable[str], proxies: Iterable[str] = ()) -> str:
    """Chromium's ``--host-resolver-rules`` value: only ``hosts`` (and subdomains) and ``proxies`` resolve."""
    rules = ["MAP * ~NOTFOUND"]
    for raw_host in hosts:
        if not raw_host:
            continue
        host = raw_host.strip(".").lower()
        if not host:
            continue
        if not _valid_resolver_host(host):
            raise ValueError(f"invalid host for resolver rules: {raw_host!r}")
        rules += [f"EXCLUDE {host}", f"EXCLUDE *.{host}"]
    for raw_proxy in proxies:
        if not raw_proxy:
            continue
        proxy = raw_proxy.strip(".").lower()
        if not proxy:
            continue
        if not _valid_resolver_host(proxy):
            raise ValueError(f"invalid proxy host for resolver rules: {raw_proxy!r}")
        rules.append(f"EXCLUDE {proxy}")
    return ", ".join(rules)
