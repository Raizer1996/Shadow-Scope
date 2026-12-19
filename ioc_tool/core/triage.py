"""Triage: rank a pile of indicators from what this machine already knows.

Paste a log, an alert or a report. Every indicator in it is checked against
local data only, then the list is ranked so the few that matter come first,
each with a one-word call: ``block``, ``watch``, ``ignore`` or ``unknown``.

Local data, in the order it is read:

    your allowlist / blocklist       core.userlists, ALLOWLIST_* env
    downloaded lists                 Feodo, SSLBL, Tor exits, CISA KEV
    offline feeds                    URLhaus, ThreatFox (core.feeds)
    the cache                        the last stored score and your verdict

**Nothing here sends an indicator anywhere, downloads a list or writes to the
database.** A list that is missing or old is reported as such (``local_data``)
instead of being counted as "no hit". Looking the top of the list up live is a
second, explicit step (``shadowscope triage --live``, or ``enrich_many`` from
an MCP client).
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from typing import Any
from urllib.parse import urlsplit

from ..modules import feodo, kev, sslbl, tor
from . import allowlist, database, defang, extractor, feeds, internal, parser, userlists
from . import score as score_mod

TOP_DEFAULT = 10
MAX_INDICATORS = 5000          # more than this in one text: the rest is counted, not checked
ACTIONS = ("block", "watch", "ignore", "unknown")
_ACTION_ORDER = {name: i for i, name in enumerate(ACTIONS)}
_WHY_MAX = 110                 # one piece of evidence, as shown

BLOCK_AT = 60                  # High and Critical
WATCH_AT = 20                  # Low and Medium

_INTERNAL_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",     # private
    "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",    # loopback, link-local, carrier NAT
    "0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4",           # unspecified, multicast, reserved
    "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
))
_INTERNAL_SUFFIXES = (
    ".local", ".lan", ".internal", ".intranet", ".corp", ".home", ".localdomain", ".home.arpa", ".localhost",
)

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_IP_TOKEN = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
_HASH_TOKEN = re.compile(r"\b[a-fA-F0-9]{32,64}\b")
_URL_TOKEN = re.compile(r"https?://\S+", re.IGNORECASE)
_EMAIL_TOKEN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+")
_DOMAIN_TOKEN = re.compile(r"(?<![A-Za-z0-9@/.-])[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")


# ---------------------------------------------------------------------------
# Finding and counting
# ---------------------------------------------------------------------------


def find(text: str) -> list[tuple[str, str, int]]:
    """Indicators in ``text`` as ``(value, type, times seen)``, first seen first.

    What counts as an indicator is the extractor's call; this only adds CVE
    ids, counts how often each one occurs, and leaves out a host that is
    only ever written as part of a URL (the URL's row already carries the
    host's evidence).
    """
    return _scan(text)[0]


def _scan(text: str) -> tuple[list[tuple[str, str, int]], list[tuple[str, str]]]:
    """``(found, internal)``: the indicators, and the ones the extractor set aside as internal."""
    if not text:
        return [], []
    extraction = extractor.extract(text)
    found = extraction.iocs
    set_aside = [
        (entry["value"], entry["type"])
        for entry in extraction.ignored
        if str(entry.get("reason", "")).startswith("internal")
    ]
    refanged = defang.refang(text)

    cves = Counter(m.upper() for m in _CVE_RE.findall(refanged))
    by_type: dict[str, list[str]] = {t: list(v) for t, v in found.items()}
    known_cves = {c.upper() for c in by_type.get("cve", [])}
    by_type.setdefault("cve", []).extend(c for c in cves if c not in known_cves)

    counts: dict[str, Counter[str]] = {
        "ip": Counter(_IP_TOKEN.findall(refanged)),
        "hash": Counter(h.lower() for h in _HASH_TOKEN.findall(refanged)),
        "email": Counter(_EMAIL_TOKEN.findall(refanged)),
        "domain": Counter(_DOMAIN_TOKEN.findall(refanged)),
        "cve": cves,
    }
    urls = set(by_type.get("url", []))
    url_counts: Counter[str] = Counter()
    for token in _URL_TOKEN.findall(refanged):
        # The extractor trims trailing punctuation; trim until it is one of its URLs.
        while token and token not in urls:
            token = token[:-1]
        if token:
            url_counts[token] += 1
    counts["url"] = url_counts

    url_hosts = {host for url in by_type.get("url", []) if (host := _host_of(url))}
    out: list[tuple[str, str, int]] = []
    for ioc_type, values in by_type.items():
        tally = counts.get(ioc_type, Counter())
        for value in values:
            key = value.upper() if ioc_type == "cve" else value
            seen = tally.get(key, 0)
            if ioc_type == "domain" and not seen and value.lower() in url_hosts:
                continue  # never written on its own: its URL stands for it
            out.append((value, ioc_type, max(1, seen)))
    return out, set_aside


def internal_reason(value: str, ioc_type: str) -> str | None:
    """Why an indicator is internal (not worth a lookup), or None.

    The shared rule in ``core/internal.py`` is asked as well, so triage never
    calls something external that the rest of the app keeps on this machine.
    """
    shared = internal.reason(value, ioc_type)
    if shared:
        return shared.replace("_", " ")
    if ioc_type == "ip":
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return None
        for net in _INTERNAL_NETS:
            if ip.version == net.version and ip in net:
                return "internal address"
        return None
    if ioc_type == "domain":
        name = value.lower().rstrip(".")
        if name == "localhost" or name.endswith(_INTERNAL_SUFFIXES):
            return "internal name"
        return None
    if ioc_type == "url":
        host = _host_of(value)
        if host:
            return internal_reason(host, "ip" if parser.detect_type(host) == "ip" else "domain")
    return None


def _host_of(url: str) -> str | None:
    try:
        host = urlsplit(url.strip()).hostname
    except ValueError:
        return None
    return host.lower().rstrip(".") if host else None


# ---------------------------------------------------------------------------
# Local data
# ---------------------------------------------------------------------------


class LocalData:
    """The downloaded lists, read once from disk. Never downloads."""

    def __init__(self) -> None:
        self.feodo: dict[str, dict[str, Any]] = feodo._load_index()
        self.sslbl: dict[str, dict[str, Any]] = sslbl._load_index()
        self.tor: set[str] = set()
        try:
            with open(tor.CACHE_FILE, encoding="utf-8", errors="replace") as handle:
                self.tor = {line.strip() for line in handle if line.strip()}
        except OSError:
            pass
        catalog = kev._read_cached_catalog() or {}
        self.kev: dict[str, dict[str, Any]] = {
            str(entry.get("cveID")).upper(): entry
            for entry in catalog.get("vulnerabilities") or []
            if isinstance(entry, dict) and entry.get("cveID")
        }
        self.feeds = {row["feed"]: row for row in feeds.status()} if feeds.enabled() else {}

    def state(self) -> dict[str, Any]:
        """What was there to check against, and what was missing or old."""
        gaps: list[str] = []
        lists: dict[str, Any] = {}
        for row in feeds.lists_status():
            lists[row["name"]] = {k: row[k] for k in ("present", "age_hours", "fresh")}
            if not row["present"]:
                gaps.append(f"{row['name']} list missing")
            elif not row["fresh"]:
                gaps.append(f"{row['name']} list {_age(row['age_hours'])} old")
        feed_state: dict[str, Any] = {}
        if not feeds.enabled():
            gaps.append("offline feeds switched off (SHADOWSCOPE_FEEDS=off)")
        else:
            for key, feed in feeds.FEEDS.items():
                row = self.feeds.get(key) or {}
                present = bool(row.get("present"))
                feed_state[feed.name] = {
                    "present": present, "age_hours": row.get("age_hours"), "fresh": bool(row.get("fresh")),
                }
                if not present:
                    gaps.append(f"{feed.name} feed missing")
                elif not row.get("fresh"):
                    gaps.append(f"{feed.name} feed {_age(row.get('age_hours'))} old")
        return {"lists": lists, "feeds": feed_state, "gaps": gaps}


def _age(hours: Any) -> str:
    try:
        value = float(hours)
    except (TypeError, ValueError):
        return "some time"
    return f"{value:g} h" if value < 48 else f"{round(value / 24)} days"


def _short(text: Any) -> str:
    out = " ".join(str(text).split())
    return out if len(out) <= _WHY_MAX else out[: _WHY_MAX - 1] + "…"


def check_local(value: str, ioc_type: str, data: LocalData | None = None, *, _with_host: bool = True) -> dict[str, Any]:
    """What this machine knows about one indicator. Reads only.

    Returns ``{ioc, type, score, tier, action, why, sources, known, cached,
    allowlisted}``. ``score`` is the composite of the local hits (same
    scorers and weights as a live lookup) or the stored score, whichever is
    higher. ``known`` is False when no local data has anything on it.
    """
    data = data or LocalData()
    out: dict[str, Any] = {
        "ioc": value, "type": ioc_type, "score": 0, "tier": score_mod.UNKNOWN_TIER, "action": "unknown",
        "why": [], "sources": [], "known": False, "cached": False, "allowlisted": False,
    }

    allowed = userlists.allow_hit(value, ioc_type) or allowlist.is_allowlisted(value, ioc_type)
    if allowed:
        out.update(allowlisted=True, known=True, tier="Safe", action="ignore")
        out["why"].append(_short(f"on your allowlist ({allowed.get('match')})"))
        return out

    hits: list[tuple[str, int]] = []

    def hit(name: str, points: int, why: str) -> None:
        hits.append((name, points))
        out["sources"].append(name)
        out["why"].append(_short(why))

    block = userlists.block_hit(value, ioc_type)
    if block:
        hit(userlists.BLOCK_SOURCE, 100, f"on your blocklist ({block.get('match')})")

    if ioc_type == "ip":
        entry = data.feodo.get(value)
        if entry:
            hit("Feodo", score_mod.calculate_feodo_score(entry),
                f"Feodo: {entry.get('malware') or 'botnet'} C2, {entry.get('status') or 'listed'}")
        if value in data.tor:
            hit("TOR", 100, "Tor exit node")
    if ioc_type == "hash" and len(value) == 40:
        entry = data.sslbl.get(value.lower())
        if entry:
            reason = entry.get("Listingreason") or entry.get("malware") or "malicious certificate"
            hit("SSLBL", score_mod.calculate_sslbl_score(entry), f"SSLBL: {reason}")
    if ioc_type == "cve":
        entry = data.kev.get(value.upper())
        if entry:
            ransom = ", used by ransomware" if str(entry.get("knownRansomwareCampaignUse")).lower() == "known" else ""
            hit("KEV", score_mod.calculate_kev_score(entry),
                f"KEV: exploited, {entry.get('vendorProject') or ''} {entry.get('product') or ''}{ransom}")

    if ioc_type in ("url", "domain", "ip"):
        found = feeds.urlhaus_url(value) if ioc_type == "url" else feeds.urlhaus_host(value)
        if found:
            if ioc_type == "url":
                detail = ", ".join(str(x) for x in (found.get("url_status"), found.get("threat")) if x)
                tags = found.get("tags") or []
                detail += f", {'/'.join(tags[:3])}" if tags else ""
            else:
                detail = f"{found.get('urls_online', 0)} of {found.get('url_count', 0)} URLs online"
            hit("URLhaus", score_mod.calculate_urlhaus_score(found), f"URLhaus feed: {detail}")
    if ioc_type in ("url", "domain", "ip", "hash"):
        found = feeds.threatfox(value, ioc_type)
        if found:
            hit("ThreatFox", score_mod.calculate_threatfox_score(found),
                f"ThreatFox feed: {found.get('malware_printable') or found.get('malware') or 'listed'}"
                f" ({found.get('threat_type') or 'ioc'}, confidence {found.get('confidence_level')})")

    local_score = score_mod.calculate_final_risk(hits)
    opinions: int | None = len(hits)

    # A URL is never better than its host.
    if ioc_type == "url" and _with_host:
        host = _host_of(value)
        if host:
            host_type = "ip" if parser.detect_type(host) == "ip" else "domain"
            host_view = check_local(host, host_type, data, _with_host=False)
            if host_view["score"] > local_score and not host_view["allowlisted"]:
                local_score = host_view["score"]
                opinions = (opinions or 0) + 1
                out["sources"].append("Host")
                out["why"].append(_short(f"host {host}: {host_view['why'][0] if host_view['why'] else 'known'}"))

    verdict: str | None = None
    cached_score: int | None = None
    row = database.get_ioc_row(value)
    if row:
        out["cached"] = True
        verdict_row = database.get_verdict(row["id"])
        verdict = verdict_row["verdict"] if verdict_row else None
        if row.get("last_score") is not None:
            cached_score = int(row["last_score"])
            cached_opinions = database.get_last_opinions(row["id"])
            when = str(row.get("last_seen") or "")[:10]
            tier = score_mod.risk_tier(cached_score, cached_opinions)
            out["why"].append(_short(f"looked up {when}: {cached_score} ({tier})"))
            if cached_opinions is None:
                opinions = None if not hits else opinions
            else:
                opinions = (opinions or 0) + cached_opinions
        if verdict:
            out["why"].append(_short(f"your verdict: {verdict}"))

    final = max(local_score, cached_score or 0)
    out["score"] = final
    out["tier"] = score_mod.risk_tier(final, opinions)
    out["known"] = bool(hits) or out["cached"] or "Host" in out["sources"]
    out["action"] = _action(final, out["tier"], verdict, out["known"])
    return out


def _action(final: int, tier: str, verdict: str | None, known: bool) -> str:
    if verdict == "malicious":
        return "block"
    if verdict in ("benign", "false_positive"):
        return "ignore"
    if final >= BLOCK_AT:
        return "block"
    if final >= WATCH_AT or verdict == "suspicious":
        return "watch"
    # Looked at before and a source vouched for it: Safe. Otherwise nobody knows.
    return "ignore" if known and tier == "Safe" else "unknown"


# ---------------------------------------------------------------------------
# The run
# ---------------------------------------------------------------------------


def rank(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Highest score first, then the most seen; allowlisted last."""
    return sorted(
        entries,
        key=lambda e: (e.get("allowlisted", False), -int(e["score"]), _ACTION_ORDER.get(e["action"], 9), -int(e["seen"])),
    )


def triage(text: str) -> dict[str, Any]:
    """Check every indicator in ``text`` locally and rank them.

    Returns ``{total, results, counts, skipped, local_data, summary}``;
    ``results`` is the whole ranked list (callers cut it to the top).
    """
    data = LocalData()
    found, set_aside = _scan(text)
    internal = list(dict.fromkeys(set_aside + [(v, t) for v, t, _ in found if internal_reason(v, t)]))
    internal_set = set(internal)
    external = [(v, t, n) for v, t, n in found if (v, t) not in internal_set]
    over = max(0, len(external) - MAX_INDICATORS)
    entries: list[dict[str, Any]] = []
    for value, ioc_type, seen in external[:MAX_INDICATORS]:
        view = check_local(value, ioc_type, data)
        view["seen"] = seen
        view["why"] = "; ".join(view["why"])
        entries.append(view)
    results = rank(entries)
    counts = {name: sum(1 for e in results if e["action"] == name) for name in ACTIONS}
    state = data.state()
    result: dict[str, Any] = {
        "total": len(external) + len(internal),  # the extractor sets internal ones aside
        "results": results,
        "counts": counts,
        "skipped": {"internal": len(internal), "over_limit": over},
        "local_data": state,
    }
    result["summary"] = summarise(result)
    return result


def summarise(result: dict[str, Any]) -> str:
    """One line: how many, what to do with them, what the check could not see."""
    counts = result["counts"]
    parts = [f"{len(result['results'])} checked locally: " + ", ".join(f"{counts[a]} {a}" for a in ACTIONS)]
    skipped = result["skipped"]
    if skipped["internal"]:
        parts.append(f"{skipped['internal']} internal skipped")
    if skipped["over_limit"]:
        parts.append(f"{skipped['over_limit']} over the limit of {MAX_INDICATORS} not checked")
    gaps = result["local_data"]["gaps"]
    if gaps:
        parts.append("Gaps in local data (shadowscope feeds update): " + ", ".join(gaps))
    if counts["unknown"]:
        parts.append("Unknown = no local data on it; a live lookup is a separate step")
    return ". ".join(parts) + "."


def apply_live(entry: dict[str, Any], live: dict[str, Any]) -> dict[str, Any]:
    """Fold a live lookup's result into a triage entry (the explicit second step)."""
    out = dict(entry)
    final = int(live.get("final_score") or 0)
    tier = score_mod.result_tier(live)
    raw_modules = live.get("modules")
    modules: dict[str, Any] = raw_modules if isinstance(raw_modules, dict) else {}
    scored = sorted(
        ((name, int(m.get("score") or 0)) for name, m in modules.items() if isinstance(m, dict)),
        key=lambda item: -item[1],
    )
    top = ", ".join(f"{name} {points}" for name, points in scored[:3] if points > 0)
    why = f"live: {final} ({tier})" + (f" from {top}" if top else "")
    missing = live.get("unavailable")
    if isinstance(missing, dict) and missing:
        why += f"; did not answer: {', '.join(sorted(missing))}"
    verdict = None
    row = database.get_ioc_row(str(entry["ioc"]))
    if row:
        verdict_row = database.get_verdict(row["id"])
        verdict = verdict_row["verdict"] if verdict_row else None
    opinions = live.get("opinions")
    known = bool(live.get("allowlisted")) or (isinstance(opinions, int) and opinions > 0) or final > 0
    out.update(
        score=final, tier=tier, live=True, known=known, cached=True,
        allowlisted=bool(live.get("allowlisted")),
        why=why[:200],
        action="ignore" if live.get("allowlisted") else _action(final, tier, verdict, known),
    )
    return out
