"""Indicators that must never be sent to a threat-intel provider.

A private address or an internal hostname says nothing to VirusTotal or
AbuseIPDB, and sending it tells a third party about the inside of the
network that is being investigated. This module is the single place that
decides what counts as internal. Two callers use it:

* :mod:`ioc_tool.core.extractor` leaves such values out of what it pulls
  from free text, and reports them as ignored.
* :mod:`ioc_tool.core.allowlist` short-circuits enrichment for them, so a
  value typed in directly is not looked up either.

Documentation ranges (``192.0.2.0/24`` and friends) and the reserved
``.example`` / ``.test`` names are deliberately not listed: they show up
in reports as placeholders and looking one up leaks nothing.

Pure stdlib. No external dependencies.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

INTERNAL_ADDRESS = "internal_address"
INTERNAL_NAME = "internal_name"

_INTERNAL_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = tuple(
    ipaddress.ip_network(net)
    for net in (
        "0.0.0.0/8",        # "this network"
        "10.0.0.0/8",       # RFC 1918
        "100.64.0.0/10",    # carrier-grade NAT (also Tailscale)
        "127.0.0.0/8",      # loopback
        "169.254.0.0/16",   # link-local
        "172.16.0.0/12",    # RFC 1918
        "192.168.0.0/16",   # RFC 1918
        "224.0.0.0/4",      # multicast
        "240.0.0.0/4",      # reserved, includes broadcast
        "::/128",           # unspecified
        "::1/128",          # loopback
        "fc00::/7",         # unique local
        "fe80::/10",        # link-local
        "ff00::/8",         # multicast
    )
)

# Final labels (or label pairs) that only resolve inside a private network.
_INTERNAL_SUFFIXES: tuple[str, ...] = (
    "local",
    "localhost",
    "localdomain",
    "lan",
    "corp",
    "internal",
    "intranet",
    "home",
    "home.arpa",
    "private",
)


def ip_reason(value: str) -> str | None:
    """Return :data:`INTERNAL_ADDRESS` for a non-routable IP, else ``None``."""
    try:
        ip = ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return None
    for net in _INTERNAL_NETS:
        if ip.version == net.version and ip in net:
            return INTERNAL_ADDRESS
    return None


def name_reason(host: str) -> str | None:
    """Return :data:`INTERNAL_NAME` for a hostname that is not public DNS.

    A single-label name (``fileserver``) is internal by definition; so is
    anything under one of the private suffixes (``dc01.corp``,
    ``nas.home.arpa``).
    """
    name = host.strip().lower().rstrip(".")
    if not name:
        return None
    if "." not in name:
        return INTERNAL_NAME
    for suffix in _INTERNAL_SUFFIXES:
        if name == suffix or name.endswith("." + suffix):
            return INTERNAL_NAME
    return None


def host_reason(host: str) -> str | None:
    """Classify a URL or e-mail host that may be an IP or a name."""
    return ip_reason(host) or (None if _is_ip(host) else name_reason(host))


def reason(value: str, ioc_type: str) -> str | None:
    """Why ``value`` must not leave the machine, or ``None`` if it may.

    Only ``ip``, ``domain``, ``url`` and ``email`` can be internal; hashes,
    CVE ids and AS numbers never are.
    """
    if not value:
        return None
    if ioc_type == "ip":
        return ip_reason(value)
    if ioc_type == "domain":
        return name_reason(value)
    if ioc_type == "url":
        try:
            host = urlparse(value if "://" in value else f"http://{value}").hostname
        except ValueError:
            return None
        return host_reason(host) if host else None
    if ioc_type == "email":
        _, _, domain = value.rpartition("@")
        return host_reason(domain) if domain else None
    return None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return False
    return True
