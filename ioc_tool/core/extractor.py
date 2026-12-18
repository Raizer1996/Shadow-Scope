"""Extract IOCs from arbitrary free-form text blobs.

Analysts receive IOCs embedded in prose — tickets, emails, threat reports,
log dumps. This module pulls them out so the rest of the enrichment pipeline
can score them in one pass.

Pipeline:

1. :func:`ioc_tool.core.defang.refang` runs over the whole blob first (in
   prose mode) so defanged variants (``1[.]2[.]3[.]4``,
   ``hxxp://evil[.]com``, ``user[at]example[.]com``) are caught alongside
   their live forms.
2. Type-specific regexes pull candidates: IP, domain, URL, hash, e-mail,
   CVE id and AS number.
3. Each candidate is validated (e.g. IPv4 strings go through
   :func:`ipaddress.ip_address`; domain candidates that look like filenames
   are rejected).
4. Candidates that are real but must not be looked up are moved to the
   ``ignored`` list with a reason:

   * ``internal_address`` / ``internal_name`` — private, loopback,
     link-local and CGNAT addresses, single-label hosts and names under
     ``.local`` / ``.corp`` / ``.lan`` / ``.internal`` (see
     :mod:`ioc_tool.core.internal`). Sending these to a provider leaks the
     inside of the network and returns nothing.
   * ``version_string`` — ``v7.12.3.4`` or ``build 10.0.19.4`` is a
     version number, not an address.
   * ``same_file`` — an MD5 or SHA-1 written next to the SHA-256 of the
     same file. Only the strongest hash is looked up; ``same_as`` names it.

5. Lists are deduplicated in first-seen order; empty buckets are dropped
   from the returned dict.

:func:`extract` returns both parts; :func:`extract_iocs` keeps the older
dict-only shape for callers that only want the indicators.

Pure stdlib. No external dependencies.
"""

from __future__ import annotations

import bisect
import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import urlparse

from . import internal
from .defang import refang

# ---------------------------------------------------------------------------
# Compiled regexes
# ---------------------------------------------------------------------------

# IPv4 — loose match, validated downstream via ipaddress.ip_address().
# Use lookarounds instead of \b so we reject things like 1.2.3.4.5 where a
# 5th octet follows. Same on the left to reject leading-dot extensions.
_IPV4_RE = re.compile(
    r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"
)

# Text that, placed directly before four dotted numbers, makes them a
# version rather than an address: "v7.12.3.4", "version 1.2.3.4",
# "build: 10.0.19.4", "firmware=2.0.1.7". Matched against the few
# characters before the candidate, anchored at their end.
_VERSION_PREFIX_RE = re.compile(
    r"\b(?:v|ver|vers|version|build|release|rev|revision|firmware)[\s.:=#-]*$",
    re.IGNORECASE,
)
_VERSION_LOOKBEHIND = 24

# Hash — MD5 (32) / SHA1 (40) / SHA256 (64) hex strings on word boundaries.
_HASH_RE = re.compile(r"\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b")

# Label that names a hash of a given length, as written before the value
# ("MD5: ...", "sha-256 = ..."). Used to pair hashes listed one per line.
_HASH_LABEL_RE: dict[int, re.Pattern[str]] = {
    32: re.compile(r"\bmd5\b", re.IGNORECASE),
    40: re.compile(r"\bsha-?1\b", re.IGNORECASE),
    64: re.compile(r"\bsha-?256\b", re.IGNORECASE),
}

# URL — http(s):// followed by non-whitespace. Trailing punctuation is
# trimmed downstream so sentences like "see http://evil.com/bad." don't
# capture the period.
_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)

# Email — RFC-ish. Requires a dot in the domain portion so generic
# strings like "foo@bar" without a TLD are rejected.
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

# Domain — broad candidate match. Filtered downstream against IP
# addresses, e-mail domains and filename extensions.
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b"
)

# CVE id — any case in the text, upper-cased on the way out.
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)

# AS number — upper-case prefix only. Lower-case "as15169" in prose is too
# easily a word followed by a number; a pasted list still gets it through
# the per-line path of the callers, which uses parser.detect_type.
_ASN_RE = re.compile(r"\bASN?(\d{1,10})\b")

# Trailing punctuation we strip from URL captures (sentence terminators,
# quotes, brackets) — common when URLs are embedded in prose.
_URL_TRAILING_PUNCT = ".,;:!?)\"'>]}"

# File extensions that often look like domains but aren't. We reject any
# domain candidate ending in one of these so `report.pdf` or `verify.php`
# doesn't surface as a "domain" IOC. Extensions that are also popular
# country codes (``.sh``, ``.pl``, ``.rs``) are left out on purpose.
_FILENAME_TLDS: frozenset[str] = frozenset({
    # code and web
    "py", "js", "css", "html", "htm", "php", "asp", "aspx", "jsp", "xml",
    "json", "yml", "yaml", "toml", "ini", "cfg", "conf", "sql",
    # documents
    "txt", "md", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "rtf", "csv", "log", "eml", "msg",
    # images
    "png", "jpg", "jpeg", "gif", "bmp", "svg", "ico",
    # binaries, scripts, installers
    "exe", "dll", "sys", "scr", "msi", "bat", "cmd", "vbs", "hta", "lnk",
    "jar", "apk", "bin", "dat", "tmp", "bak",
    # archives and images of disks
    "zip", "rar", "gz", "tar", "iso", "img", "dmp", "pcap", "evtx",
})

VERSION_STRING = "version_string"
SAME_FILE = "same_file"


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------


@dataclass
class Extraction:
    """What :func:`extract` found.

    ``iocs`` is keyed by type (``ip``, ``domain``, ``url``, ``hash``,
    ``email``, ``cve``, ``asn``); empty types are absent.

    ``ignored`` lists values that were recognised and deliberately left
    out, each as ``{"value", "type", "reason"}`` plus ``same_as`` for a
    hash that duplicates another one.
    """

    iocs: dict[str, list[str]] = field(default_factory=dict)
    ignored: list[dict[str, str]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _dedup_preserve(items: Iterable[str]) -> list[str]:
    """Return items deduplicated, preserving first-seen order."""
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _is_valid_ipv4(candidate: str) -> bool:
    """Return True if ``candidate`` parses as an IPv4 address."""
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return isinstance(ip, ipaddress.IPv4Address)


def _strip_url_trailing(url: str) -> str:
    """Trim sentence punctuation from the tail of a URL capture.

    Balances simple brackets/parens so ``(http://x.com/path)`` doesn't
    lose its closing slash but ``http://x.com/path)`` (no opening paren)
    does drop the trailing paren.
    """
    while url and url[-1] in _URL_TRAILING_PUNCT:
        last = url[-1]
        if last == ")" and url.count("(") > url.count(")"):
            break
        if last == "]" and url.count("[") > url.count("]"):
            break
        if last == "}" and url.count("{") > url.count("}"):
            break
        url = url[:-1]
    return url


def _url_host(url: str) -> str:
    """Return the lowercased hostname for a URL, or '' if unparseable."""
    try:
        host = urlparse(url).hostname or ""
    except ValueError:
        return ""
    return host.lower()


def _looks_like_filename(candidate: str) -> bool:
    """Reject domain-looking strings whose final label is a known file ext."""
    final_label = candidate.rsplit(".", 1)[-1].lower()
    return final_label in _FILENAME_TLDS


def _tld_is_alpha(candidate: str) -> bool:
    """The trailing label must be at least 2 alphabetic characters."""
    final_label = candidate.rsplit(".", 1)[-1]
    return len(final_label) >= 2 and final_label.isalpha()


def _is_version_number(text: str, start: int) -> bool:
    """True when the dotted number starting at ``start`` follows a version word."""
    before = text[max(0, start - _VERSION_LOOKBEHIND):start]
    return bool(_VERSION_PREFIX_RE.search(before))


class _Ignored:
    """Collects left-out values; a value that is also accepted is not ignored."""

    def __init__(self) -> None:
        self._items: dict[tuple[str, str], dict[str, str]] = {}

    def add(self, value: str, ioc_type: str, reason: str, **extra: str) -> None:
        self._items.setdefault(
            (ioc_type, value), {"value": value, "type": ioc_type, "reason": reason, **extra}
        )

    def finish(self, accepted: dict[str, list[str]]) -> list[dict[str, str]]:
        return [
            item
            for (ioc_type, value), item in self._items.items()
            if value not in accepted.get(ioc_type, ())
        ]


def _pair_hashes(text: str) -> tuple[list[str], dict[str, str]]:
    """Find hashes and fold the ones that describe one file together.

    Returns ``(kept, duplicates)`` where ``duplicates`` maps a dropped hash
    to the stronger hash of the same file. Two layouts count as one file:

    * several hashes of *different* lengths on one line
      (``md5,sha1,sha256`` rows, ``MD5 x  SHA256 y``);
    * consecutive lines that each hold exactly one hash, each one labelled
      with its own algorithm (``MD5: x`` / ``SHA256: y``).

    A plain list of unlabelled hashes, one per line, is never merged: those
    are different files.
    """
    line_starts = [0] + [m.end() for m in re.finditer(r"\n", text)]
    by_line: dict[int, list[tuple[int, str]]] = {}
    order: list[str] = []
    for match in _HASH_RE.finditer(text):
        value = match.group(0).lower()
        line = bisect.bisect_right(line_starts, match.start()) - 1
        by_line.setdefault(line, []).append((match.start(), value))
        order.append(value)

    groups: list[list[str]] = []
    standalone: set[str] = set()  # seen at least once outside any group
    pending: list[str] = []       # labelled single-hash lines being collected
    pending_line = -2

    def flush() -> None:
        nonlocal pending
        if len(pending) > 1:
            groups.append(pending)
        else:
            standalone.update(pending)
        pending = []

    for line in sorted(by_line):
        found = by_line[line]
        values = _dedup_preserve(v for _, v in found)
        lengths = {len(v) for v in values}
        if len(values) > 1:
            flush()
            if len(lengths) == len(values):          # one of each algorithm
                groups.append(values)
            else:
                standalone.update(values)
            continue
        start, value = found[0]
        prefix = text[line_starts[line]:start]
        labelled = bool(_HASH_LABEL_RE[len(value)].search(prefix))
        continues = (
            labelled
            and pending
            and line == pending_line + 1
            and len(value) not in {len(p) for p in pending}
        )
        if not continues:
            flush()
        if labelled:
            pending.append(value)
            pending_line = line
        else:
            standalone.add(value)
    flush()

    # A hash that also stands alone somewhere stays its own indicator.
    duplicates: dict[str, str] = {}
    for group in groups:
        strongest = max(group, key=len)
        for value in group:
            if value != strongest and value not in standalone:
                duplicates.setdefault(value, strongest)

    kept = [v for v in _dedup_preserve(order) if v not in duplicates]
    return kept, duplicates


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def extract(text: str) -> Extraction:
    """Extract all IOCs from a free-form text blob, and say what was left out.

    Refangs the input first (so ``1[.]2[.]3[.]4`` and ``hxxp://evil[.]com``
    are caught the same as their live forms), then runs regex extractors
    for each supported type. See the module docstring for the rules that
    move a value from ``iocs`` to ``ignored``.
    """
    if not text:
        return Extraction()

    refanged = refang(text, prose=True)
    ignored = _Ignored()

    # --- IPs ---------------------------------------------------------------
    ips: list[str] = []
    for match in _IPV4_RE.finditer(refanged):
        cand = match.group(0)
        if not _is_valid_ipv4(cand):
            continue
        if _is_version_number(refanged, match.start()):
            ignored.add(cand, "ip", VERSION_STRING)
        elif internal.ip_reason(cand):
            ignored.add(cand, "ip", internal.INTERNAL_ADDRESS)
        else:
            ips.append(cand)
    ips = _dedup_preserve(ips)

    # --- URLs --------------------------------------------------------------
    # A URL's host is an indicator in its own right: the domain bucket (or
    # the IP bucket) picks it up below, so reputation that only exists for
    # the host is not lost behind a URL nobody has seen before.
    urls: list[str] = []
    url_spans: list[tuple[int, int, str]] = []
    for match in _URL_RE.finditer(refanged):
        url = _strip_url_trailing(match.group(0))
        if not url:
            continue
        host = _url_host(url)
        url_spans.append((match.start(), match.end(), host))
        why = internal.host_reason(host) if host else None
        if why:
            ignored.add(url, "url", why)
        else:
            urls.append(url)
    urls = _dedup_preserve(urls)

    # --- Emails ------------------------------------------------------------
    emails: list[str] = []
    email_domains: set[str] = set()
    for cand in _EMAIL_RE.findall(refanged):
        domain = cand.rsplit("@", 1)[-1].lower()
        email_domains.add(domain)
        why = internal.host_reason(domain)
        if why:
            ignored.add(cand, "email", why)
        else:
            emails.append(cand)
    emails = _dedup_preserve(emails)

    # --- Hashes ------------------------------------------------------------
    # Lowercased for consistent downstream comparisons (most threat-intel
    # APIs are case-insensitive but lowercase is the sharing convention).
    hashes, duplicate_of = _pair_hashes(refanged)
    for value, strongest in duplicate_of.items():
        ignored.add(value, "hash", SAME_FILE, same_as=strongest)

    # --- CVE ids and AS numbers --------------------------------------------
    cves = _dedup_preserve(c.upper() for c in _CVE_RE.findall(refanged))
    asns = _dedup_preserve(f"AS{digits.lstrip('0') or '0'}" for digits in _ASN_RE.findall(refanged))

    # --- Domains -----------------------------------------------------------
    # Searched in a copy of the text where every URL is reduced to its
    # host, so path and query pieces (``/verify.php``, ``?file=a.dat``)
    # never surface as domains. E-mail domains are left to the e-mail
    # indicator, which already carries its domain's reputation.
    pieces: list[str] = []
    cursor = 0
    for start, end, host in url_spans:
        pieces.append(refanged[cursor:start])
        pieces.append(f" {host} ")
        cursor = end
    pieces.append(refanged[cursor:])
    domain_text = "".join(pieces)

    ip_set = set(ips)
    domains: list[str] = []
    for cand in _DOMAIN_RE.findall(domain_text):
        lowered = cand.lower()
        if cand in ip_set:
            continue
        if lowered in email_domains:
            continue
        if _looks_like_filename(cand):
            continue
        if not _tld_is_alpha(cand):
            continue
        if internal.name_reason(lowered):
            ignored.add(cand, "domain", internal.INTERNAL_NAME)
            continue
        domains.append(cand)
    domains = _dedup_preserve(domains)

    result: dict[str, list[str]] = {
        "ip": ips,
        "domain": domains,
        "url": urls,
        "hash": hashes,
        "email": emails,
        "cve": cves,
        "asn": asns,
    }
    # Drop empty buckets — callers expect a tight dict for summaries.
    iocs = {k: v for k, v in result.items() if v}
    return Extraction(iocs=iocs, ignored=ignored.finish(iocs))


def extract_iocs(text: str) -> dict[str, list[str]]:
    """Extract all IOCs from a free-form text blob.

    Returns a dict keyed by IOC type::

        {"ip": ["1.2.3.4", "9.9.9.9"],
         "domain": ["evil.com"],
         "url": ["http://evil.com/bad"],
         "hash": ["f7d6a82..."],
         "email": ["attacker@evil.com"],
         "cve": ["CVE-2024-3400"],
         "asn": ["AS15169"]}

    Each list is deduplicated and order-preserving (first-seen wins).
    Empty lists are omitted from the returned dict. Internal addresses,
    version numbers and duplicate hashes are left out; use :func:`extract`
    to see them.
    """
    return extract(text).iocs
