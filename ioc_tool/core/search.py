"""Search across everything ShadowScope has stored locally. Cache-only.

One query answers "where have I seen this?" over: indicator values, analyst
verdicts and their notes, free notes, case names, tags, the indexed source
fields (malware family, registrar, source tags) and — only when ``deep`` is
asked for — the raw text of every cached source answer.

Free text is split into words; every word must match somewhere (AND),
case-insensitively. A word matches an indicator value anywhere inside it
(``113.70`` finds the address), but text only as a whole word: ``tor``
finds "Tor exit node" and ``tor-exit``, not "vector" or "monitor". A ``*``
at either end lifts that limit on that side (``emot*``, ``*tor*``).
``"quoted phrases"`` stay together. The structured filters (type, score,
verdict, case, …) narrow the same result.
"""

from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timedelta
from functools import lru_cache
from typing import Any

from . import database, score
from . import defang as defang_mod

TYPES = ("ip", "domain", "url", "hash", "cve", "asn", "email")
SORTS = {
    "score": "COALESCE(i.last_score, -1) DESC, i.last_seen DESC",
    "recent": "i.last_seen DESC",
    "value": "LOWER(i.value) ASC",
}
MAX_TERMS = 8
MAX_TERM_LEN = 100

_TERM_RE = re.compile(r'"([^"]+)"|(\S+)')
_CASE_SQL = "(SELECT t.case_name FROM ioc_tags t WHERE t.ioc_id = i.id AND t.case_name IS NOT NULL LIMIT 1)"
_NOTES_SQL = "(SELECT COUNT(*) FROM ioc_notes n WHERE n.ioc_id = i.id)"
_WATCH_SQL = "EXISTS (SELECT 1 FROM watchlist w WHERE w.ioc_id = i.id)"
# Last recorded step in the score history: newest snapshot minus the one
# before it. Only snapshots made by the same score formula are compared, so
# a formula change never shows up as a jump. NULL with fewer than two.
_CHANGE_SQL = (
    "(SELECT a.score - b.score FROM score_history a JOIN score_history b "
    "ON b.ioc_id = a.ioc_id AND b.id < a.id "
    "AND COALESCE(b.score_version, 1) = COALESCE(a.score_version, 1) "
    "WHERE a.id = (SELECT MAX(h.id) FROM score_history h WHERE h.ioc_id = i.id) "
    "ORDER BY b.id DESC LIMIT 1)"
)

# A word character for matching: letters and digits of any script. "_", "."
# and "-" separate words, so "false" finds "false_positive".
_WORD_CHAR = r"[^\W_]"


def _text(expr: str) -> str:
    """SQL: the term is in ``expr`` as a whole word (LIKE narrows first, cheaply)."""
    return f"(LOWER({expr}) LIKE :p ESCAPE '\\' AND ss_word(:w, {expr}))"


_VERDICT = _text("COALESCE(i.verdict, '')")
_VERDICT_NOTE = _text("COALESCE(i.verdict_note, '')")
_CASE_NAME = _text("COALESCE(t.case_name, '')")
_TAG = _text("COALESCE(t.tag, '')")
_TAG_NOTE = _text("COALESCE(t.note, '')")

# (label shown to the user, SQL that is true when the bound term matches)
_FIELD_MATCHERS: tuple[tuple[str, str], ...] = (
    # An indicator is found by any part of it: "113.70", "evil", a hash prefix.
    ("indicator", "LOWER(i.value) LIKE :p ESCAPE '\\'"),
    ("verdict", f"({_VERDICT} OR {_VERDICT_NOTE})"),
    ("note", f"EXISTS (SELECT 1 FROM ioc_notes n WHERE n.ioc_id = i.id AND {_text('n.body')})"),
    ("case", f"EXISTS (SELECT 1 FROM ioc_tags t WHERE t.ioc_id = i.id AND {_CASE_NAME})"),
    ("tag", f"EXISTS (SELECT 1 FROM ioc_tags t WHERE t.ioc_id = i.id AND ({_TAG} OR {_TAG_NOTE}))"),
    ("source field", f"EXISTS (SELECT 1 FROM enrichment_fields f WHERE f.ioc_id = i.id AND {_text('f.value')})"),
)
_DEEP_MATCHER = ("source data", f"EXISTS (SELECT 1 FROM enrichments e WHERE e.ioc_id = i.id AND {_text('e.data')})")


def parse_terms(q: str | None) -> list[str]:
    """Split free text into lower-cased search terms (quoted phrases kept whole)."""
    terms: list[str] = []
    for phrase, word in _TERM_RE.findall(q or ""):
        raw = (phrase or word).strip()
        if not raw:
            continue
        # Let a defanged paste (1[.]2[.]3[.]4, hxxp://…) find the real value.
        term = defang_mod.refang(raw).lower()[:MAX_TERM_LEN]
        if term.strip("*") and term not in terms:
            terms.append(term)
        if len(terms) >= MAX_TERMS:
            break
    return terms


def _like(term: str) -> str:
    escaped = term.strip("*").replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


@lru_cache(maxsize=256)
def _word_re(term: str) -> re.Pattern[str]:
    """The term as a whole word; a ``*`` at an end lifts the limit on that side.

    The limit only applies where the term itself ends in a letter or digit:
    ``.exe`` or ``c2.bad.example/`` have nothing to be a word boundary of.
    """
    core = term.strip("*")
    left = "" if term.startswith("*") or not re.match(_WORD_CHAR, core[:1]) else f"(?<!{_WORD_CHAR})"
    right = "" if term.endswith("*") or not re.match(_WORD_CHAR, core[-1:]) else f"(?!{_WORD_CHAR})"
    return re.compile(left + re.escape(core) + right, re.IGNORECASE)


def _ss_word(term: Any, text: Any) -> int:
    if not term or text is None:
        return 0
    return 1 if _word_re(str(term)).search(str(text)) else 0


def _connect() -> sqlite3.Connection:
    conn = database.get_db_connection()
    conn.create_function("ss_word", 2, _ss_word, deterministic=True)
    return conn


def _bind(sql: str, n: int) -> str:
    return sql.replace(":p", f":t{n}").replace(":w", f":w{n}")


def search(
    q: str | None = None,
    *,
    types: list[str] | None = None,
    min_score: int | None = None,
    max_score: int | None = None,
    verdict: str | None = None,
    case: str | None = None,
    watched: bool | None = None,
    has_notes: bool | None = None,
    since_days: int | None = None,
    min_change: int | None = None,
    deep: bool = False,
    sort: str = "score",
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    """Run a search. Returns ``{"total", "terms", "rows"}``.

    ``deep`` also reads the raw text of every stored source answer. It is
    off unless asked for: that text is large and full of incidental words.

    ``verdict`` / ``case`` accept a concrete value, ``"any"`` (has one) or
    ``"none"`` (has none). ``min_change`` keeps indicators whose score moved
    by at least that much, up or down, at its last recorded step. Unknown
    ``sort`` falls back to score order. Each row carries ``change`` (that
    step; ``None`` with fewer than two snapshots).
    """
    terms = parse_terms(q)
    matchers = _FIELD_MATCHERS + ((_DEEP_MATCHER,) if deep else ())
    where: list[str] = []
    params: dict[str, Any] = {}

    for n, term in enumerate(terms):
        params[f"t{n}"] = _like(term)
        params[f"w{n}"] = term
        where.append("(" + " OR ".join(_bind(sql, n) for _, sql in matchers) + ")")

    wanted = [t for t in (types or []) if t in TYPES]
    if wanted:
        marks = []
        for n, t in enumerate(wanted):
            params[f"ty{n}"] = t
            marks.append(f":ty{n}")
        where.append(f"i.type IN ({', '.join(marks)})")
    if min_score is not None:
        params["smin"] = int(min_score)
        where.append("i.last_score >= :smin")
    if max_score is not None:
        params["smax"] = int(max_score)
        where.append("COALESCE(i.last_score, 0) <= :smax")
    if verdict == "any":
        where.append("i.verdict IS NOT NULL")
    elif verdict == "none":
        where.append("i.verdict IS NULL")
    elif verdict:
        params["verdict"] = verdict
        where.append("i.verdict = :verdict")
    if case == "any":
        where.append(f"{_CASE_SQL} IS NOT NULL")
    elif case == "none":
        where.append(f"{_CASE_SQL} IS NULL")
    elif case:
        params["case"] = case
        where.append("EXISTS (SELECT 1 FROM ioc_tags t WHERE t.ioc_id = i.id AND t.case_name = :case)")
    if watched is not None:
        where.append(_WATCH_SQL if watched else f"NOT {_WATCH_SQL}")
    if has_notes is not None:
        where.append(f"{_NOTES_SQL} {'>' if has_notes else '='} 0")
    if since_days is not None and since_days > 0:
        params["since"] = (datetime.now() - timedelta(days=int(since_days))).isoformat(sep=" ")
        where.append("i.last_seen >= :since")
    if min_change is not None and min_change > 0:
        params["chg"] = int(min_change)
        where.append(f"ABS(COALESCE({_CHANGE_SQL}, 0)) >= :chg")

    where_sql = (" WHERE " + " AND ".join(where)) if where else ""
    order = SORTS.get(sort, SORTS["score"])
    conn = _connect()
    try:
        total = int(conn.execute(f"SELECT COUNT(*) AS n FROM iocs i{where_sql}", params).fetchone()["n"])
        rows = [dict(r) for r in conn.execute(
            f"SELECT i.id, i.value, i.type, i.last_score, i.last_seen, i.verdict, "
            f"{_CASE_SQL} AS case_name, {_NOTES_SQL} AS notes, {_WATCH_SQL} AS watched, "
            f"{_CHANGE_SQL} AS change "
            f"FROM iocs i{where_sql} ORDER BY {order} LIMIT :lim OFFSET :off",
            {**params, "lim": max(1, min(int(limit), 500)), "off": max(0, int(offset))},
        ).fetchall()]

        out = []
        for r in rows:
            matched: list[str] = []
            for term in terms:
                for label, sql in matchers:
                    if label in matched:
                        continue
                    hit = conn.execute(
                        f"SELECT 1 FROM iocs i WHERE i.id = :id AND {sql}",
                        {"id": r["id"], "p": _like(term), "w": term},
                    ).fetchone()
                    if hit:
                        matched.append(label)
            # Say *which* source answered with the text, not just "source data".
            if "source data" in matched and terms:
                clause = " OR ".join(_bind(_text("e.data"), n) for n in range(len(terms)))
                srcs = conn.execute(
                    f"SELECT DISTINCT e.source FROM enrichments e WHERE e.ioc_id = :id AND ({clause}) ORDER BY e.source",
                    {"id": r["id"], **{f"t{n}": _like(t) for n, t in enumerate(terms)},
                     **{f"w{n}": t for n, t in enumerate(terms)}},
                ).fetchall()
                matched[matched.index("source data")] = "source data: " + ", ".join(s["source"] for s in srcs[:6])
            last_score = r["last_score"]
            out.append({
                "ioc": r["value"],
                "type": r["type"],
                "score": int(last_score) if last_score is not None else None,
                "tier": (score.risk_tier(last_score, database.get_last_opinions(r["id"]))
                         if last_score is not None else None),
                "change": int(r["change"]) if r["change"] is not None else None,
                "verdict": r["verdict"],
                "case": r["case_name"],
                "watched": bool(r["watched"]),
                "notes": int(r["notes"]),
                "last_seen": str(r["last_seen"]) if r["last_seen"] is not None else None,
                "matched": matched,
            })
    finally:
        conn.close()
    return {"total": total, "terms": terms, "rows": out}
