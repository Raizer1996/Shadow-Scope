"""What an indicator *is*, kept apart from how bad it is.

The composite score answers "how malicious". It cannot also answer "what
kind of thing is this": a Tor exit, a research scanner, a CDN edge and a
public DNS resolver all collect abuse reports for reasons that have nothing
to do with the party behind one connection. :func:`classify` reads the
already-fetched module data and returns class labels for the result's
``classes`` field. It never changes a score and never does I/O.

Each label is ``{"key", "label", "evidence"}``: a stable key for code, a
short text for people, and the sources that said so.
"""

from __future__ import annotations

import re
from typing import Any

# Stable order of the output: anonymisers first, then role, then hosting.
_ORDER = (
    "tor_exit", "vpn", "proxy", "relay", "public_resolver", "scanner",
    "common_service", "cdn", "cloud", "honeypot", "popular_site", "whitelisted",
)

_RESOLVER_HOST_RE = re.compile(
    r"^(?:"
    r"dns\.google|one\.one\.one\.one|dns\d*\.quad9\.net|"
    r"(?:resolver\d|dns)\.opendns\.com|"
    r"(?:dns|unfiltered|family)\.adguard(?:-dns)?\.com|"
    r"dns\d*\.nextdns\.io|"
    r"[a-z0-9-]+\.cleanbrowsing\.org|"
    r"(?:public-)?dns-?[a-z0-9]*\.(?:verisign\.com|level3\.net|comodo\.com)"
    r")$"
)

# Organisations that scan the whole internet for research and say so in
# their reverse DNS.
_SCANNER_SUFFIXES = (
    ".shodan.io", ".censys-scanner.com", ".binaryedge.ninja", ".shadowserver.org",
    ".stretchoid.com", ".internet-census.org", ".onyphe.net", ".internet-measurement.com",
    ".scan.leakix.org", ".criminalip.com", ".recyber.net", ".alphastrike.io",
)

_TOR_HOST_RE = re.compile(r"(?:^|[.\-])tor[-.]?(?:exit|relay)(?:[.\-\d]|$)")

# Checked in order: the first match wins, so "Akamai Connected Cloud" (the
# former Linode: plain hosting) is not taken for the Akamai CDN.
_ORG_RULES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"akamai connected cloud|linode", re.I), "cloud", "Linode"),
    (re.compile(r"cloudflare", re.I), "cdn", "Cloudflare"),
    (re.compile(r"akamai", re.I), "cdn", "Akamai"),
    (re.compile(r"fastly", re.I), "cdn", "Fastly"),
    (re.compile(r"cloudfront", re.I), "cdn", "Amazon CloudFront"),
    (re.compile(r"\b(?:imperva|incapsula)\b", re.I), "cdn", "Imperva"),
    (re.compile(r"\b(?:bunnycdn|bunny\.net|bunnyway)\b", re.I), "cdn", "Bunny"),
    (re.compile(r"\b(?:cdn77|datacamp)\b", re.I), "cdn", "CDN77"),
    (re.compile(r"\b(?:edgio|edgecast|limelight)\b", re.I), "cdn", "Edgio"),
    (re.compile(r"\bsucuri\b", re.I), "cdn", "Sucuri"),
    (re.compile(r"\b(?:amazon|aws)\b", re.I), "cloud", "Amazon AWS"),
    (re.compile(r"\bgoogle\b", re.I), "cloud", "Google"),
    (re.compile(r"\bmicrosoft\b", re.I), "cloud", "Microsoft Azure"),
    (re.compile(r"\bdigitalocean\b", re.I), "cloud", "DigitalOcean"),
    (re.compile(r"\bovh\b", re.I), "cloud", "OVH"),
    (re.compile(r"\bhetzner\b", re.I), "cloud", "Hetzner"),
    (re.compile(r"\b(?:vultr|choopa|the constant company)\b", re.I), "cloud", "Vultr"),
    (re.compile(r"\boracle\b", re.I), "cloud", "Oracle Cloud"),
    (re.compile(r"\b(?:alibaba|aliyun)\b", re.I), "cloud", "Alibaba Cloud"),
    (re.compile(r"\btencent\b", re.I), "cloud", "Tencent Cloud"),
    (re.compile(r"\bscaleway\b", re.I), "cloud", "Scaleway"),
    (re.compile(r"\bcontabo\b", re.I), "cloud", "Contabo"),
)

_SHODAN_TAGS = {
    "cdn": ("cdn", "CDN edge"),
    "cloud": ("cloud", "Cloud hosting"),
    "scanner": ("scanner", "Internet scanner"),
    "honeypot": ("honeypot", "Honeypot"),
    "vpn": ("vpn", "VPN"),
    "proxy": ("proxy", "Proxy"),
    "tor": ("tor_exit", "Tor exit"),
}

_OTX_POPULAR = frozenset({"majestic", "alexa", "akamai"})


def _data(modules: dict[str, Any], name: str) -> dict[str, Any]:
    entry = modules.get(name)
    data = entry.get("data") if isinstance(entry, dict) else None
    return data if isinstance(data, dict) else {}


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _hostnames(modules: dict[str, Any]) -> list[tuple[str, str]]:
    """``(hostname, source)`` pairs from every source that reports reverse DNS."""
    out: list[tuple[str, str]] = []

    def add(value: Any, source: str) -> None:
        host = _text(value).lower().rstrip(".")
        if host and (host, source) not in out:
            out.append((host, source))

    add(_data(modules, "rDNS").get("ptr"), "rDNS")
    add(_data(modules, "IPinfo").get("hostname"), "IPinfo")
    for name, key in (("Shodan", "hostnames"), ("AbuseIPDB", "hostnames")):
        values = _data(modules, name).get(key)
        if not isinstance(values, list):
            # AbuseIPDB nests its payload one level down.
            inner = _data(modules, name).get("data")
            values = inner.get(key) if isinstance(inner, dict) else None
        for value in values if isinstance(values, list) else []:
            add(value, name)
    return out


def _orgs(modules: dict[str, Any]) -> list[tuple[str, str]]:
    """``(organisation name, source)`` pairs: who announces or runs the address."""
    out: list[tuple[str, str]] = []

    def add(value: Any, source: str) -> None:
        text = _text(value)
        if text:
            out.append((text, source))

    add(_data(modules, "IPinfo").get("org"), "IPinfo")
    shodan = _data(modules, "Shodan")
    add(shodan.get("isp"), "Shodan")
    add(shodan.get("org"), "Shodan")
    abstract = _data(modules, "AbstractAPI")
    for key in ("company", "asn"):
        block = abstract.get(key)
        if isinstance(block, dict):
            add(block.get("name"), "AbstractAPI")
    system = _data(modules, "Censys").get("autonomous_system")
    if isinstance(system, dict):
        add(system.get("name") or system.get("description"), "Censys")
    return out


class _Labels:
    def __init__(self) -> None:
        self._items: dict[str, dict[str, Any]] = {}

    def add(self, key: str, label: str, evidence: str) -> None:
        item = self._items.get(key)
        if item is None:
            self._items[key] = {"key": key, "label": label, "evidence": [evidence]}
        elif evidence not in item["evidence"]:
            item["evidence"].append(evidence)

    def __contains__(self, key: str) -> bool:
        return key in self._items

    def result(self) -> list[dict[str, str]]:
        ordered = sorted(
            self._items.values(),
            key=lambda i: _ORDER.index(i["key"]) if i["key"] in _ORDER else len(_ORDER),
        )
        return [{"key": i["key"], "label": i["label"], "evidence": "; ".join(i["evidence"])} for i in ordered]


def _classify_ip(modules: dict[str, Any], labels: _Labels) -> None:
    from ..web import _synthesis  # pure helpers, no web framework behind them

    anon = _synthesis.synth_anon(modules) or {}
    sources = anon.get("confidence_sources") or {}

    def said(flag: str) -> str:
        return ", ".join(sources.get(flag) or []) or "provider flags"

    if anon.get("is_tor"):
        labels.add("tor_exit", "Tor exit", said("tor"))
    if anon.get("is_vpn") and not anon.get("is_tor"):
        brand = _text(anon.get("vpn_brand"))
        labels.add("vpn", f"VPN · {brand}" if brand else "VPN", said("vpn"))
    if anon.get("is_residential_proxy"):
        labels.add("proxy", "Residential proxy", said("residential_proxy"))
    elif anon.get("is_proxy"):
        labels.add("proxy", "Proxy", said("proxy"))
    if anon.get("is_relay"):
        labels.add("relay", "Privacy relay", said("relay"))

    for host, source in _hostnames(modules):
        if _RESOLVER_HOST_RE.match(host):
            labels.add("public_resolver", "Public DNS resolver", f"{source}: {host}")
        if host.endswith(_SCANNER_SUFFIXES):
            labels.add("scanner", "Internet scanner", f"{source}: {host}")
        if "tor_exit" not in labels and _TOR_HOST_RE.search(host):
            labels.add("tor_exit", "Tor exit", f"{source}: {host}")

    noise = _data(modules, "GreyNoise")
    name = _text(noise.get("name"))
    named = name if name and name.lower() != "unknown" else ""
    if noise.get("noise") is True:
        kind = _text(noise.get("classification")).lower()
        detail = "GreyNoise: seen scanning the internet"
        if kind == "benign" and named:
            detail = f"GreyNoise: benign scanner, {named}"
        labels.add("scanner", "Internet scanner", detail)
    if noise.get("riot") is True:
        label = f"Common business service · {named}" if named else "Common business service"
        labels.add("common_service", label, "GreyNoise RIOT")

    for tag in _data(modules, "Shodan").get("tags") or []:
        hit = _SHODAN_TAGS.get(_text(tag).lower())
        if hit and not (hit[0] == "vpn" and "tor_exit" in labels):
            labels.add(hit[0], hit[1], f"Shodan tag: {tag}")

    for org, source in _orgs(modules):
        for pattern, key, who in _ORG_RULES:
            if pattern.search(org):
                text = "CDN edge" if key == "cdn" else "Cloud hosting"
                if key not in labels:
                    labels.add(key, f"{text} · {who}", f"{source}: {org}")
                else:
                    labels.add(key, "", f"{source}: {org}")
                break


def _classify_name(modules: dict[str, Any], labels: _Labels) -> None:
    marks = {
        _text(item.get("source")).lower()
        for item in _data(modules, "OTX").get("validation") or []
        if isinstance(item, dict)
    }
    if "whitelist" in marks:
        labels.add("whitelisted", "Whitelisted by OTX", "OTX validation")
    ranked = sorted(marks & _OTX_POPULAR)
    if ranked:
        labels.add("popular_site", "Popular site", "OTX validation: " + ", ".join(ranked))


def classify(ioc_type: Any, modules: Any) -> list[dict[str, str]]:
    """Class labels for one result's modules. ``[]`` when nothing applies.

    Tolerates compacted or malformed module entries: anything that is not a
    dict with a dict ``data`` is skipped.
    """
    if not isinstance(modules, dict) or not modules:
        return []
    labels = _Labels()
    try:
        if ioc_type == "ip":
            _classify_ip(modules, labels)
        elif ioc_type in ("domain", "url", "email"):
            _classify_name(modules, labels)
    except Exception:  # noqa: BLE001 - labels are an extra; never fail a lookup over them
        return labels.result()
    return labels.result()
