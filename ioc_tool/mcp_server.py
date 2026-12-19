"""ShadowScope MCP server — expose the enrichment pipeline to MCP clients.

Runs the orchestrator **in-process** (no REST server needed) over stdio so
an agent such as Claude Code can call ``enrich_ioc`` / ``extract_and_enrich``
directly. Same ``.env`` + SQLite cache as the CLI.

Install + run::

    pip install "shadowscope[mcp]"
    shadowscope-mcp                      # stdio transport

Register with Claude Code::

    claude mcp add --scope user shadowscope -- shadowscope-mcp

stdout is the JSON-RPC channel: nothing in this module (or the pipeline it
calls) may ``print()`` to stdout. Diagnostics go to stderr.
"""

from __future__ import annotations

import asyncio
import os
import sys
from typing import Any

from ioc_tool import __version__
from ioc_tool.core import (
    database,
    defang,
    enrich,
    envfile,
    extractor,
    feeds,
    llm,
    parser,
    paths,
    related,
    score,
    search,
    timeline,
    userlists,
)
from ioc_tool.core import report as report_mod
from ioc_tool.core import triage as triage_mod

try:
    from mcp.server.mcpserver import MCPServer
except ImportError as exc:  # pragma: no cover - import guard
    raise SystemExit(
        "shadowscope-mcp needs the 'mcp' package (>=2.3): pip install 'shadowscope[mcp]'"
    ) from exc

_SUPPORTED_TYPES = ("ip", "domain", "url", "hash", "cve", "asn", "email")
_MAX_BULK = 50
_MAX_TEXT = 256_000

server = MCPServer(
    name="shadowscope",
    version=__version__,
    instructions=(
        "IOC enrichment + composite risk scoring (0-100: Safe/Low/Medium/High/"
        "Critical) from VirusTotal, AbuseIPDB, OTX, GreyNoise, abuse.ch feeds, "
        "NVD/EPSS/KEV and more. Pass IPs, domains, URLs, hashes, CVE IDs or ASNs; "
        "defanged forms (1[.]2[.]3[.]4, hxxp://) are accepted. Results are cached "
        "for 24h; set no_cache=true to force a refetch. For a pile of indicators "
        "(a log, an alert, a report) call triage(text) first: it ranks them from "
        "local data only and sends nothing. The analyst tools "
        "(search_cache, related_indicators, ioc_timeline, report, record, "
        "list_cases, watchlist, user_list, delete_ioc) read and write "
        "only the local database and never call a provider; most need the IOC to "
        "have been enriched first."
    ),
)


def _classify(ioc: str) -> tuple[str, str] | dict[str, Any]:
    """Return ``(value, type)`` or an error dict for unsupported input."""
    raw = (ioc or "").strip()
    if not raw:
        return {"error": "empty ioc"}
    ioc_type = parser.detect_type(raw)
    if ioc_type not in _SUPPORTED_TYPES:
        return {
            "error": f"unsupported or unrecognised IOC: {raw!r}",
            "supported_types": list(_SUPPORTED_TYPES),
        }
    return parser.normalize_value(raw, ioc_type), ioc_type


def _compact_modules(modules: dict[str, Any]) -> dict[str, Any]:
    """Per-source ``{score, detail}`` one-liners instead of raw provider payloads.

    A single IP can carry >100 KB of raw Shodan / Censys / OTX JSON; that is
    far more than an agent needs to judge an IOC and blows past most clients'
    tool-result limits. ``verbose=true`` returns the raw ``data`` instead.
    """
    from ioc_tool.web.api import _ui_detail  # lazy: pulls in FastAPI

    out: dict[str, Any] = {}
    for name, entry in (modules or {}).items():
        if not isinstance(entry, dict):
            continue
        sc = entry.get("score")
        raw = entry.get("data")
        data: dict[str, Any] = raw if isinstance(raw, dict) else {}
        try:
            detail = _ui_detail(name, int(sc or 0), data)
        except Exception:  # detail is best-effort; never fail the tool over it
            detail = ""
        item: dict[str, Any] = {"score": sc, "detail": detail}
        for flag in ("rate_limited", "fallback_used"):
            if data.get(flag):
                item[flag] = data[flag]
        out[name] = item
    return out


def _deep_opt(deep: bool) -> dict[str, Any]:
    """Passed on only when asked for, so a plain call is unchanged."""
    return {"deep": True} if deep else {}


def _context_line(result: dict[str, Any], *, defang_output: bool) -> str:
    """Hosting, registration, age, links: the dashboard's CONTEXT line as one string."""
    from ioc_tool.web import _synthesis  # lazy, like _ui_detail below
    from ioc_tool.web.api import _synthesize_geo

    raw = result.get("modules")
    modules = raw if isinstance(raw, dict) else {}
    ioc_type = str(result.get("type") or "")
    try:
        geo = _synthesize_geo(modules) if ioc_type == "ip" else None
    except Exception:
        geo = None
    bits = _synthesis.context_bits(ioc_type, str(result.get("ioc") or ""), modules, geo)
    if defang_output:
        # Host names sit after these words; the rest is plain facts.
        bits = [
            f"{word} {defang.defang(rest)}" if word in ("rDNS", "host", "domain") and rest else bit
            for bit in bits
            for word, _, rest in [bit.partition(" ")]
        ]
    return " · ".join(bits)


def _shape(result: dict[str, Any], *, defang_output: bool, verbose: bool = False) -> dict[str, Any]:
    """Add the tier label, compact the modules unless ``verbose``, optionally defang ``ioc``."""
    out = dict(result)
    out["risk_tier"] = score.result_tier(out)  # before compaction: it reads module data
    context = _context_line(out, defang_output=defang_output)  # also needs the raw data
    if context:
        out["context"] = context
    if not verbose:
        out["modules"] = _compact_modules(out.get("modules") or {})
        # What the indicator is, as plain labels; the evidence is in verbose.
        out["classes"] = [
            str(c["label"]) for c in out.get("classes") or [] if isinstance(c, dict) and c.get("label")
        ]
    if defang_output and isinstance(out.get("ioc"), str):
        out["ioc"] = defang.defang(out["ioc"])
    return out


@server.tool()
async def enrich_ioc(
    ioc: str,
    no_cache: bool = False,
    summary: bool = False,
    defang_output: bool = False,
    verbose: bool = False,
    deep: bool = False,
    only: str = "",
) -> dict[str, Any]:
    """Enrich one IOC (IP / domain / URL / hash / CVE / ASN) across every applicable source.

    Returns ``{ioc, type, modules: {Source: {score, detail}}, final_score, risk_tier}``,
    plus ``context`` when there is something to say: one line of what the indicator is
    (where it is hosted, registrar and age, file type, CVSS / EPSS / KEV, linked malware).
    When the result says ``degraded: true``, call this again **without** ``no_cache``:
    sources that answered are served from the 24 h cache and only the ones listed in
    ``unavailable`` are fetched again.
    ``held`` lists scarce sources that were **not asked**, to save quota: VirusTotal when
    the free sources already say Critical, Censys for an IP below Medium. Their absence
    is not a "no hit". ``deep=true`` asks them too.
    ``only="virustotal,otx"`` asks just the named sources: every other source contributes
    its last stored answer and is not contacted (local checks always run).
    ``verbose=true`` swaps each source's one-line ``detail`` for its raw provider ``data``
    (can be >100 KB for an IP). ``summary=true`` appends an ``llm_summary`` verdict from
    local Ollama when reachable. ``defang_output=true`` defangs the returned ``ioc``.
    """
    classified = _classify(ioc)
    if isinstance(classified, dict):
        return classified
    value, ioc_type = classified
    options = _deep_opt(deep)
    if only.strip():
        named, unknown = enrich.resolve_only(only)
        if unknown or not named:
            return {"error": f"unknown source(s): {', '.join(unknown) or '(none given)'}",
                    "sources": list(enrich.SOURCE_NAMES)}
        options = {**options, "only": named}
    result = await enrich.enrich_ioc_async(value, ioc_type, no_cache=no_cache, **options)
    if summary:
        verdict = await asyncio.to_thread(llm.summarize, result)
        if verdict:
            result["llm_summary"] = verdict
    return _shape(result, defang_output=defang_output, verbose=verbose)


@server.tool()
async def enrich_many(
    iocs: list[str],
    no_cache: bool = False,
    defang_output: bool = False,
    verbose: bool = False,
    deep: bool = False,
) -> dict[str, Any]:
    """Enrich up to 50 IOCs concurrently. Returns ``{results: [...], skipped: [{ioc, reason}]}``.

    Results are compact (per-source ``{score, detail}``) unless ``verbose=true``.
    Scarce quota (VirusTotal: 4 a minute) goes to hashes and URLs first, then IPs, then
    domains. ``deep=true`` asks the scarce sources for every indicator (see ``enrich_ioc``).
    """
    if len(iocs) > _MAX_BULK:
        return {"error": f"too many IOCs ({len(iocs)}); max {_MAX_BULK} per call"}
    typed: list[tuple[str, str]] = []
    skipped: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw in iocs:
        classified = _classify(raw)
        if isinstance(classified, dict):
            skipped.append({"ioc": raw, "reason": classified["error"]})
            continue
        if classified in seen:
            continue
        seen.add(classified)
        typed.append(classified)
    results = await enrich.enrich_many_async(typed, no_cache=no_cache, **_deep_opt(deep)) if typed else []
    return {
        "results": [_shape(r, defang_output=defang_output, verbose=verbose) for r in results],
        "skipped": skipped,
    }


@server.tool()
async def extract_and_enrich(
    text: str,
    enrich_found: bool = True,
    no_cache: bool = False,
    defang_output: bool = False,
    verbose: bool = False,
    deep: bool = False,
) -> dict[str, Any]:
    """Pull IOCs out of free text (log lines, a report, an email) and optionally enrich them.

    Returns ``{extracted: {type: [values]}, ignored: [...], results: [...], skipped: [...]}``.

    ``ignored`` lists values that were recognised and deliberately not looked
    up, each with a ``reason``: ``internal_address`` / ``internal_name``
    (private network, never sent to a provider), ``version_string``
    (``v1.2.3.4`` is not an address) and ``same_file`` (an MD5 or SHA-1 next
    to the SHA-256 of the same file; ``same_as`` names the hash that was used).
    """
    if len(text) > _MAX_TEXT:
        return {"error": f"text too long ({len(text)} chars); max {_MAX_TEXT}"}
    extraction = await asyncio.to_thread(extractor.extract, text)
    found = extraction.iocs
    out: dict[str, Any] = {"extracted": found}
    if extraction.ignored:
        out["ignored"] = extraction.ignored
    if not enrich_found:
        return out
    flat = [v for t, vals in found.items() if t in _SUPPORTED_TYPES for v in vals]
    bulk = await enrich_many(
        flat[:_MAX_BULK], no_cache=no_cache, defang_output=defang_output, verbose=verbose, deep=deep
    )
    out.update(bulk)
    if len(flat) > _MAX_BULK:
        out["truncated"] = len(flat) - _MAX_BULK
    return out


@server.tool()
def triage(text: str, top: int = 10, defang_output: bool = False) -> dict[str, Any]:
    """Rank the indicators in free text (a log, an alert, a report) from local data only.

    No network, no API spend, nothing written: each indicator is checked
    against your block/allow lists, the downloaded lists (Feodo, SSLBL, Tor,
    KEV), the offline URLhaus and ThreatFox feeds and the local cache, then
    ranked by score and by how often it occurs.

    Returns ``{summary, total, counts, results: [{ioc, type, seen, score,
    tier, action, why}], more, gaps}``. ``action`` is ``block`` (score 60+),
    ``watch`` (20-59), ``ignore`` (allowlisted, or looked up before and
    Safe) or ``unknown`` (no local data: not a clean bill). ``gaps`` names
    local data that was missing or old. To judge the unknown ones, pass
    them to ``enrich_many`` as a second step (that does call providers).
    """
    if len(text) > _MAX_TEXT:
        return {"error": f"text too long ({len(text)} chars); max {_MAX_TEXT}"}
    result = triage_mod.triage(text)
    limit = max(1, min(int(top or triage_mod.TOP_DEFAULT), 50))
    shown = []
    for entry in result["results"][:limit]:
        row = {k: entry[k] for k in ("ioc", "type", "seen", "score", "tier", "action", "why")}
        if defang_output:
            row["ioc"] = defang.defang(row["ioc"])
            row["why"] = defang.defang(row["why"])
        shown.append(row)
    return {
        "summary": result["summary"],
        "total": result["total"],
        "counts": result["counts"],
        "results": shown,
        "more": max(0, len(result["results"]) - len(shown)),
        "skipped": result["skipped"],
        "gaps": result["local_data"]["gaps"],
    }


@server.tool()
def show_cached(ioc: str) -> dict[str, Any]:
    """Return what the local cache already holds for an IOC — no network, no API spend.

    ``{"cached": false}`` when the IOC has never been enriched here.
    """
    classified = _classify(ioc)
    if isinstance(classified, dict):
        return classified
    value, ioc_type = classified
    ioc_id = database.get_ioc_id(value)
    if not ioc_id:
        return {"ioc": value, "type": ioc_type, "cached": False}
    conn = database.get_db_connection()
    try:
        row = conn.execute(
            "SELECT last_score, first_seen, last_seen FROM iocs WHERE id = ?", (ioc_id,)
        ).fetchone()
        sources = conn.execute(
            "SELECT source, MAX(timestamp) AS ts, score FROM enrichments "
            "WHERE ioc_id = ? GROUP BY source",
            (ioc_id,),
        ).fetchall()
    finally:
        conn.close()
    last_score = row["last_score"] if row else None
    opinions = database.get_last_opinions(ioc_id)
    return {
        "ioc": value,
        "type": ioc_type,
        "cached": True,
        "final_score": last_score,
        "risk_tier": score.risk_tier(last_score, opinions),
        "opinions": opinions,
        # Scarce sources not asked on the latest run: absent, but not a "no hit".
        "held": database.get_last_held(ioc_id),
        "first_seen": row["first_seen"] if row else None,
        "last_seen": row["last_seen"] if row else None,
        "sources": {r["source"]: {"score": r["score"], "fetched_at": r["ts"]} for r in sources},
    }


@server.tool()
def list_sources() -> dict[str, Any]:
    """Which enrichment sources are usable right now (API key present or no key needed)."""
    from ioc_tool.web.api import _SOURCE_REGISTRY

    out: dict[str, Any] = {}
    for src in _SOURCE_REGISTRY:
        env = src.get("env")
        configured = True if env is None else bool(os.getenv(env))
        out[src["id"]] = {
            "configured": configured or bool(src.get("anonymous_ok")),
            "env": env,
            "types": src["types"],
        }
    problems = envfile.warnings()
    if problems:
        out["_env_warnings"] = problems  # key names and line numbers only, never values
    # Local copies of the abuse.ch dumps: present, row count, age.
    out["_feeds"] = {"mode": feeds.mode(), "items": feeds.status()}
    return out


@server.tool()
def cache_stats() -> dict[str, Any]:
    """Row counts, on-disk size and per-source breakdown of the local SQLite cache."""
    stats = database.cache_stats()
    stats.pop("db_path", None)
    return stats


# ---------------------------------------------------------------------------
# Analyst tools — local database only, no provider calls
# ---------------------------------------------------------------------------

def _cached(ioc: str) -> tuple[int, str, str] | dict[str, Any]:
    """``(ioc_id, value, type)`` for an IOC already in the cache, else an error dict."""
    classified = _classify(ioc)
    if isinstance(classified, dict):
        return classified
    value, ioc_type = classified
    ioc_id = database.get_ioc_id(value)
    if not ioc_id:
        return {"error": f"{value!r} is not in the local cache — run enrich_ioc first", "ioc": value, "cached": False}
    return int(ioc_id), value, ioc_type


@server.tool()
def search_cache(
    query: str = "",
    types: str = "",
    min_score: int | None = None,
    verdict: str = "",
    case: str = "",
    watched: bool | None = None,
    deep: bool = False,
    limit: int = 25,
) -> dict[str, Any]:
    """Search everything stored locally — no network, no API spend.

    ``query`` words must all match somewhere: indicator, verdict, notes, case,
    tags or malware family. A word finds an indicator by any part of it, and
    text as a whole word (``tor`` finds "Tor exit", not "vector"); end a word
    with ``*`` for a prefix. ``deep=true`` also reads the raw text the sources
    returned (org names, hostnames; noisier). Use
    ``"quoted phrases"`` for exact text. ``types`` is comma-separated
    (ip,domain,url,hash,cve,asn). ``verdict`` / ``case`` take a value, ``any``
    or ``none``. Each row says where it matched and how far its score moved
    the last time it was recorded (``change``; null with no earlier score).
    """
    wanted = [t.strip().lower() for t in types.split(",") if t.strip()]
    bad = [t for t in wanted if t not in search.TYPES]
    if bad:
        return {"error": f"unknown type(s): {', '.join(bad)}", "supported_types": list(search.TYPES)}
    if verdict and verdict not in ("any", "none", *database.VERDICTS):
        return {"error": f"verdict must be one of: any, none, {', '.join(database.VERDICTS)}"}
    return search.search(
        query, types=wanted, min_score=min_score, verdict=verdict or None, case=case or None,
        watched=watched, deep=deep, limit=max(1, min(int(limit), 100)),
    )


@server.tool()
def related_indicators(ioc: str, limit: int = 8) -> dict[str, Any]:
    """What else to look at for a cached IOC — from local data only.

    Groups: same case, same malware, same network, same domain, hosts seen
    with it (DNS / rDNS / passive DNS), certificate subdomains, shared tags,
    same registrar. Items with ``cached: false`` are only named in the data
    and have not been enriched yet.
    """
    found = _cached(ioc)
    if isinstance(found, dict):
        return found
    ioc_id, value, ioc_type = found
    return {"ioc": value, "type": ioc_type,
            "groups": related.related_for(ioc_id, value, ioc_type, limit=max(1, min(int(limit), 30)))}


@server.tool()
def ioc_timeline(ioc: str, limit: int = 40) -> dict[str, Any]:
    """Every dated fact about a cached IOC, newest first (UTC).

    Mixes what sources reported (registered, first/last seen, listed) with
    local history (score changes, verdicts, notes, case, watchlist).
    """
    found = _cached(ioc)
    if isinstance(found, dict):
        return found
    ioc_id, value, _ = found
    events = timeline.timeline_for(ioc_id)
    cap = max(1, min(int(limit), 200))
    return {"ioc": value, "total": len(events), "events": events[:cap]}


@server.tool()
def report(ioc: str = "", case: str = "") -> dict[str, Any]:
    """A shareable Markdown report on one cached IOC, or on a whole case.

    Pass exactly one of ``ioc`` / ``case``. Indicators are defanged.
    """
    if bool(ioc.strip()) == bool(case.strip()):
        return {"error": "pass exactly one of ioc or case"}
    if case.strip():
        built = report_mod.case_report(case.strip())
        if built is None:
            return {"error": f"no case named {case.strip()!r}"}
        return {"case": case.strip(), "markdown": report_mod.to_markdown(built[1])}
    found = _cached(ioc)
    if isinstance(found, dict):
        return found
    ioc_id, value, ioc_type = found
    return {"ioc": value, "markdown": report_mod.to_markdown(report_mod.ioc_report(ioc_id, value, ioc_type)[1])}


def _case_of(ioc_id: int) -> str | None:
    conn = database.get_db_connection()
    try:
        row = conn.execute(
            "SELECT case_name FROM ioc_tags WHERE ioc_id = ? AND case_name IS NOT NULL AND case_name != '' LIMIT 1",
            (ioc_id,),
        ).fetchone()
        return str(row[0]) if row else None
    finally:
        conn.close()


@server.tool()
def record(ioc: str, verdict: str = "", note: str = "", case: str = "") -> dict[str, Any]:
    """Record what was concluded about a stored indicator (local database only).

    Give any of: ``verdict`` (malicious, suspicious, benign, false_positive,
    or ``clear`` to remove it), ``note`` (free text) and ``case`` (a case
    name, created if new; ``none`` takes the indicator out of its case).
    With a verdict the note is stored as the reason for it; on its own it
    is added to the indicator's notes. A verdict sits beside the computed
    score and never changes it. Nothing is written when any part is not
    valid. Returns the indicator's verdict, case and notes as they now are.
    """
    found = _cached(ioc)
    if isinstance(found, dict):
        return found
    ioc_id, value, _ = found
    wanted = verdict.strip().lower().replace(" ", "_")
    body = note.strip()
    case_name = " ".join(case.split())[:80]
    if wanted and wanted != "clear" and wanted not in database.VERDICTS:
        return {"error": f"verdict must be one of: {', '.join(database.VERDICTS)}, clear", "ioc": value}
    if not (wanted or body or case_name):
        return {"error": "nothing to record: give a verdict, a note or a case", "ioc": value}

    done: list[str] = []
    if wanted == "clear":
        database.set_verdict(ioc_id, None)
        done.append("verdict cleared")
    elif wanted:
        database.set_verdict(ioc_id, wanted, body[:1000] or None)
        done.append("verdict")
    if body and (not wanted or wanted == "clear"):
        database.add_note(ioc_id, body[:2000])
        done.append("note")
    if case_name.lower() == "none":
        database.set_ioc_case(value, None)
        done.append("case removed")
    elif case_name:
        database.upsert_case(case_name)
        database.set_ioc_case(value, case_name)
        done.append("case")
    return {
        "ioc": value,
        "recorded": done,
        "verdict": database.get_verdict(ioc_id),
        "case": _case_of(ioc_id),
        "notes": database.list_notes(ioc_id),
    }


@server.tool()
def delete_ioc(ioc: str, confirm: bool = False) -> dict[str, Any]:
    """Remove one indicator and everything stored about it from the local database.

    Source answers, notes, case membership, score history, the watch entry
    and the verdict go with it; block/allow list entries stay. It cannot be
    undone, so the call only reports what would go until ``confirm=true``.
    Ask the person before confirming.
    """
    found = _cached(ioc)
    if isinstance(found, dict):
        return found
    ioc_id, value, _ = found
    holds = database.ioc_footprint(ioc_id)
    if not confirm:
        return {"ioc": value, "deleted": False, "would_remove": holds,
                "hint": "nothing deleted; call again with confirm=true once the person agrees"}
    database.delete_ioc(value)
    return {"ioc": value, "deleted": True, "removed": holds}


@server.tool()
def list_cases() -> dict[str, Any]:
    """Every case with its status, description and member indicators."""
    meta = database.get_case_meta()
    names = {row["case_name"] for row in database.list_cases_with_summary()} | set(meta)
    cases = []
    for name in sorted(names):
        members = database.list_iocs_for_case(name)
        scores = [m["last_score"] for m in members if m.get("last_score") is not None]
        info = meta.get(name, {})
        cases.append({
            "case": name, "status": info.get("status", "open"), "description": info.get("description") or None,
            "max_score": max(scores) if scores else None,
            "indicators": [{"ioc": m["value"], "type": m["type"], "score": m.get("last_score")} for m in members],
        })
    return {"cases": cases}


@server.tool()
def watchlist(action: str = "list", ioc: str = "", threshold: int = 20) -> dict[str, Any]:
    """The watchlist: indicators re-checked for score changes from the dashboard.

    ``action``: ``list`` (default), ``add`` or ``remove`` (both need ``ioc``).
    ``threshold`` is the score move that raises an alert. Re-checking itself
    is done from the dashboard's Watch tab — it spends API quota.
    """
    act = action.strip().lower()
    if act == "list":
        return {"watched": [
            {"ioc": r["value"], "type": r["type"], "score": r["score"], "threshold": r["threshold"],
             "last_checked": str(r["last_checked"])[:16] if r["last_checked"] else None, "last_delta": r["last_delta"]}
            for r in database.watch_list()
        ]}
    if act not in ("add", "remove"):
        return {"error": "action must be list, add or remove"}
    found = _cached(ioc)
    if isinstance(found, dict):
        return found
    ioc_id, value, _ = found
    if act == "add":
        if not 1 <= int(threshold) <= 100:
            return {"error": "threshold must be 1-100"}
        database.watch_add(ioc_id, int(threshold))
        return {"ioc": value, "watch": database.watch_get(ioc_id)}
    return {"ioc": value, "removed": database.watch_remove(ioc_id)}


@server.tool()
def user_list(
    action: str = "list",
    list_name: str = "",
    pattern: str = "",
    note: str = "",
    entry_id: int | None = None,
) -> dict[str, Any]:
    """The user's own blocklist / allowlist (stored locally, applied at once).

    ``action``: ``list`` (default); ``add`` needs ``list_name`` (block|allow)
    and ``pattern`` (IP, CIDR, domain — covers subdomains —, URL, hash, CVE,
    ASN); ``remove`` needs ``entry_id``; ``check`` tells which entry, if any,
    covers ``pattern``. Blocked scores 100; allowed skips all lookups.
    """
    act = action.strip().lower()
    if act == "list":
        return {"entries": userlists.entries()}
    if act == "add":
        try:
            return {"added": userlists.add(list_name.strip().lower(), pattern, note)}
        except ValueError as exc:
            return {"error": str(exc)}
    if act == "remove":
        if entry_id is None:
            return {"error": "remove needs entry_id (see action=list)"}
        return {"removed": userlists.remove(int(entry_id))}
    if act == "check":
        classified = _classify(pattern)
        if isinstance(classified, dict):
            return classified
        return {"ioc": classified[0], "match": userlists.match(classified[0], classified[1])}
    return {"error": "action must be list, add, remove or check"}


def _bootstrap() -> None:
    """Load the same ``.env`` the CLI uses and make sure the DB schema exists.

    ``paths.env_file()`` is the package folder in a source checkout and the
    per-user home (``%LOCALAPPDATA%\\ShadowScope`` / ``SHADOWSCOPE_HOME``) when
    installed. Looking only beside the package left an installed MCP server
    with no API keys.
    """
    for problem in envfile.load():
        print(f"shadowscope-mcp: {problem}", file=sys.stderr)
    paths.ensure_data_dir()
    refusal = database.removed_workspace_problem()
    if refusal:
        print(f"shadowscope-mcp: {refusal}", file=sys.stderr)
        sys.exit(2)
    database.init_db()


def main() -> None:
    _bootstrap()
    # Keeps the offline feeds fresh while the server runs (auto mode, key set).
    feeds.start_background_refresh()
    try:
        server.run(transport="stdio")
    except KeyboardInterrupt:  # pragma: no cover
        print("shadowscope-mcp: stopped", file=sys.stderr)


if __name__ == "__main__":
    main()
