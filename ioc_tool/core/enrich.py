"""Per-IOC enrichment orchestrator.

This module fans out a single IOC across every applicable threat-intel
source, applies the cache-aware refresh policy, scores each response,
persists fresh data to SQLite, and returns a unified result dict for the
UI / output layers.

# Concurrency model
The 16 external sources (VT, AbuseIPDB, Shodan, IPQS, IPinfo, Tor list,
WHOIS, URLhaus, GreyNoise, ThreatFox, MalwareBazaar, OTX, URLscan, ...)
are all I/O-bound `requests` calls with no inter-dependencies. Each
per-source task is dispatched via :func:`asyncio.to_thread` and the full
batch is awaited with :func:`asyncio.gather`, so wall-clock time becomes
roughly ``max(per-source latency)`` instead of the sum.

We deliberately keep the underlying modules sync (`requests`-based) and
delegate them onto the default thread pool rather than rewriting against
``aiohttp``. That keeps the existing ``responses`` test suite green and
avoids touching every ``ioc_tool/modules/*.py`` file.

Public surface:

- :func:`enrich_ioc` — sync wrapper, the historical entry point used by
  ``cli.handle_enrich`` and ``cli.handle_show``. Internally drives the
  async pipeline with :func:`asyncio.run`.
- :func:`enrich_ioc_async` — coroutine form, suitable for a future
  bulk-parallel mode that fans out across multiple IOCs at once.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
from collections.abc import Callable
from contextvars import ContextVar
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlparse

from ..modules import (
    abstract_api,
    abuseipdb,
    censys,
    crtsh,
    ctlogs,
    epss,
    feodo,
    greynoise,
    ip_quality_score,
    ipinfo_mod,
    kev,
    malwarebazaar,
    nvd,
    otx,
    pdns,
    pulsedive,
    rdns,
    shodan_mod,
    sslbl,
    threatfox,
    tor,
    urlhaus,
    urlscan,
    vt,
    whois_mod,
    yaraify,
)
from ..modules import (
    asn as asn_mod,
)
from . import (
    allowlist,
    classify,
    database,
    heuristics,
    http,
    parser,
    ratelimit,
    score,
    urlinfo,
    userlists,
)

# Per-call ``--no-cache`` toggle — propagates from enrich_ioc{,_async}
# into _run_source via a ContextVar so we don't have to thread the flag
# through every per-source asyncio.to_thread call site. ``asyncio.to_thread``
# preserves the active context for the worker thread, so a value set in
# the orchestrator is visible to the source worker without any glue.
no_cache_ctx: ContextVar[bool] = ContextVar("no_cache_ctx", default=False)

# Spend order. Some buckets are scarce (VirusTotal: 4 requests a minute), so
# in a batch the order decides which indicators get an answer and which come
# back ``rate_limited``. Lower goes first:
#
#   hash, URL   the payload and the link: where one scarce lookup most often
#               settles the question, and what free sources cover least
#   IP          well covered by free reputation sources (AbuseIPDB, GreyNoise)
#   e-mail      scored through its domain
#   domain      bare domains last: a URL already brings its host along
#
# The same number orders a batch (``enrich_many_async``) and the queue at an
# empty bucket (``ratelimit.priority_ctx``). A URL's host and an e-mail's
# domain are looked up inside the parent's run and inherit its priority.
SPEND_PRIORITY: dict[str, int] = {'hash': 0, 'url': 0, 'ip': 1, 'email': 2, 'domain': 3}
_SPEND_PRIORITY_OTHER = 4   # CVE, ASN: none of their sources is scarce

# ``--wait``: how long one request may queue for a token.
DEFAULT_WAIT_S = 900.0
# Head start each priority group gets over the next when a plain batch fans
# out. Worker threads race to the bucket, so without it "started first" does
# not reliably mean "reached VirusTotal's four free tokens first".
_SPEND_STAGGER_S = 0.05
# In wait mode a batch runs this many indicators at a time. Each waiting
# request holds a worker thread, so an unbounded fan-out would park the whole
# thread pool behind VirusTotal and stall the free sources too. Matches
# VirusTotal's 4 a minute.
_WAIT_CONCURRENCY = 4


def spend_priority(ioc_type: str) -> int:
    """Where ``ioc_type`` stands in the queue for scarce sources (lower first)."""
    return SPEND_PRIORITY.get(ioc_type, _SPEND_PRIORITY_OTHER)


# Cache TTL — how long a cached row is considered fresh before we refetch.
# Defaults to 24 h to match the historical behaviour; can be tuned via the
# ``CACHE_TTL_HOURS`` env var (float supported for sub-hour increments).
# Unparseable or non-positive values fall back to 24 h.
_DEFAULT_CACHE_TTL_HOURS = 24.0


def _cache_ttl_hours() -> float:
    """Resolve the cache TTL in hours from the env, with a 24 h fallback."""
    raw = os.getenv("CACHE_TTL_HOURS", "").strip()
    if not raw:
        return _DEFAULT_CACHE_TTL_HOURS
    try:
        value = float(raw)
    except ValueError:
        return _DEFAULT_CACHE_TTL_HOURS
    return value if value > 0 else _DEFAULT_CACHE_TTL_HOURS


# ---------------------------------------------------------------------------
# Cache retention (auto-prune)
# ---------------------------------------------------------------------------
#
# ``CACHE_TTL_HOURS`` only governs *freshness* (when to refetch); without a
# janitor the SQLite table would grow forever because ``add_enrichment``
# always INSERTs. The hook below runs at most once per process *and* once
# per 24 h per workspace, deleting rows older than ``RETENTION_DAYS``
# (default 90 d). Set ``AUTO_PRUNE=0`` to disable entirely — analysts who
# manage retention via cron / `shadowscope cache prune` can opt out.

_DEFAULT_RETENTION_DAYS = 90.0
_AUTO_PRUNE_INTERVAL_HOURS = 24.0
_auto_prune_done: set[str] = set()  # workspaces already checked this process


# ---------------------------------------------------------------------------
# Provider failover (VT → OTX on 429)
# ---------------------------------------------------------------------------
#
# VirusTotal's free tier (4 req/min) is the tightest in the fan-out; OTX
# (10 req/min default) covers the same IP/domain/hash territory with
# overlapping coverage. When the rate-limit ledger flags VT as throttled
# during this fan-out, we add OTX synchronously (if it wasn't already in
# the planned task list) and stamp a ``fallback_used`` annotation on the
# VT entry so the analyst can see we substituted.
#
# The decision is purely additive — it never modifies the composite score
# formula. Opt out via ``SHADOWSCOPE_FAILOVER_DISABLE=1``.

# Subset of IOC types that overlap between VT and OTX. URL is excluded
# deliberately: the task spec scopes failover to IP/domain/hash.
_OTX_FAILOVER_TYPES = frozenset({"ip", "domain", "hash"})


def _failover_enabled() -> bool:
    """Default-on. ``SHADOWSCOPE_FAILOVER_DISABLE=1`` skips the fallback path."""
    raw = os.getenv("SHADOWSCOPE_FAILOVER_DISABLE", "").strip().lower()
    return raw not in {"1", "true", "yes", "on"}


def _retention_days() -> float:
    raw = os.getenv("RETENTION_DAYS", "").strip()
    if not raw:
        return _DEFAULT_RETENTION_DAYS
    try:
        value = float(raw)
    except ValueError:
        return _DEFAULT_RETENTION_DAYS
    return value if value > 0 else _DEFAULT_RETENTION_DAYS


def _auto_prune_enabled() -> bool:
    """Honour ``AUTO_PRUNE`` env. Default on; ``0``/``false``/``no`` disable."""
    raw = os.getenv("AUTO_PRUNE", "1").strip().lower()
    return raw not in {"0", "false", "no", "off", ""}


def maybe_auto_prune() -> None:
    """Run an age-based prune at most once per process per workspace per day.

    Silent: errors are swallowed so a broken DB never blocks enrichment. The
    last-prune timestamp is stored in the workspace's ``meta`` table so a
    long-running daemon and a one-shot CLI invocation see the same schedule.
    """
    if not _auto_prune_enabled():
        return
    try:
        db_path = database.DB_PATH
        if db_path in _auto_prune_done:
            return
        _auto_prune_done.add(db_path)

        last_raw = database.get_meta("last_prune")
        if last_raw:
            try:
                last = datetime.fromisoformat(last_raw)
                if datetime.now() - last < timedelta(hours=_AUTO_PRUNE_INTERVAL_HOURS):
                    return
            except ValueError:
                pass  # corrupt timestamp → fall through and run prune

        database.prune_enrichments_older_than(_retention_days())
        database.set_meta("last_prune", datetime.now().isoformat())
    except Exception:
        # Maintenance must never break the user-facing enrichment path.
        pass

# ---------------------------------------------------------------------------
# Cache freshness
# ---------------------------------------------------------------------------


def should_refresh(timestamp_str: str | None) -> bool:
    """Return True when the cached row is older than ``CACHE_TTL_HOURS`` or unparseable."""
    if not timestamp_str:
        return True
    try:
        # SQLite default timestamp is often 'YYYY-MM-DD HH:MM:SS.ssssss'
        last_check = (
            datetime.fromisoformat(timestamp_str)
            if 'T' in timestamp_str
            else datetime.strptime(timestamp_str, '%Y-%m-%d %H:%M:%S.%f')
        )
    except ValueError:
        try:
            last_check = datetime.strptime(timestamp_str, '%Y-%m-%d %H:%M:%S')
        except Exception:
            return True

    return datetime.now() - last_check > timedelta(hours=_cache_ttl_hours())


# ---------------------------------------------------------------------------
# Per-source worker
# ---------------------------------------------------------------------------
#
# Each source contributes one entry to the gather. The worker is
# intentionally simple: check cache, fetch if stale, score, persist.
# Returning a tuple lets the caller assemble the results dict outside
# the thread (so we never share dict state across tasks).
#
# Sentinel for sources that fetch info-only data (Shodan, IPinfo) — they
# still appear in the results dict but their score does NOT feed into
# the composite. The historical behavior already appended 0 for IPQS /
# AbuseIPDB / etc., so info-only sources are flagged via a separate
# boolean rather than score-value introspection.


_SourceResult = tuple[str, dict, int, bool]
# (display_name, data, score, contributes_to_composite)


class Unavailable:
    """A source that did not *answer* — as opposed to answering "no hit".

    Produced by :func:`_run_source` when the fetcher returned ``None`` but
    the HTTP failure ledger (``core.http.failures_ctx``) shows the source
    timed out, was rate-limited, errored upstream or rejected our key, or
    when the fetcher itself raised. The composite is still computed from
    the sources that did answer, but the result is flagged ``degraded`` and
    — when an opinion source is missing — the score is **not** persisted as
    the IOC's new ``last_score`` / history point, so a throttled bulk run
    can never produce a fake "score dropped to 0" alert.
    """

    __slots__ = ("display_name", "reason", "contributes")

    def __init__(self, display_name: str, reason: str, contributes: bool = True):
        self.display_name = display_name
        self.reason = reason
        self.contributes = contributes

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Unavailable({self.display_name!r}, {self.reason!r})"


def _failure_for(keys: tuple[str, ...]) -> str | None:
    for key in keys:
        reason = http.failure_reason(key)
        if reason:
            return reason
    return None


def _run_source(
    ioc_id: int,
    source_key: str,
    display_name: str,
    fetcher: Callable[[], dict | None],
    scorer: Callable[[dict], int] | None,
    *,
    info_only: bool = False,
    cache_filter: Callable[[dict], dict | None] | None = None,
    post_process: Callable[[dict], tuple[dict, int]] | None = None,
    no_cache: bool = False,
    http_keys: tuple[str, ...] | None = None,
) -> _SourceResult | Unavailable | None:
    """Run a single enrichment source: cache → fetch → score → persist.

    Parameters mirror the historical per-source blocks in :func:`enrich_ioc`:

    * ``cache_filter`` runs on the raw fetcher payload BEFORE persistence
      (used by Shodan, which returns ``{"error": ...}`` on auth failures —
      we treat those as no-data and skip the DB write).
    * ``post_process`` is a hook used exclusively by WHOIS, whose payload
      contains :class:`datetime` objects that must be normalised to ISO
      strings before JSON-encoding into SQLite. Returns the
      ``(serialisable_data, score)`` pair to persist + return.
    * ``no_cache`` (or :data:`no_cache_ctx` set to ``True``) bypasses the
      cache-hit branch and always refetches. Fresh data is still written
      to the cache so subsequent calls without the flag benefit from the
      new row.
    """
    if _left_out(display_name):
        # ``only`` named other sources: this one is not asked. Its last
        # stored answer still counts, whatever its age, so the composite
        # stays the whole picture rather than the named sources alone.
        stored = database.get_latest_enrichment(ioc_id, source_key)
        if not stored:
            return None
        return (display_name, json.loads(stored['data']), stored['score'], not info_only)

    if not (no_cache or no_cache_ctx.get()):
        cached = database.get_latest_enrichment(ioc_id, source_key)
        if cached and not should_refresh(cached['timestamp']):
            data = json.loads(cached['data'])
            return (display_name, data, cached['score'], not info_only)

    try:
        data = fetcher()
    except Exception as exc:  # never-crash contract, but don't pretend it was "no hit"
        return Unavailable(display_name, f"exception:{type(exc).__name__}", not info_only)
    if cache_filter is not None and data is not None:
        data = cache_filter(data)
    if data is None:
        # Tri-state: did the source answer "nothing", or not answer at all?
        # ``http_keys`` lets a DB source key differ from the module's HTTP
        # bucket key (asn_bgpview → asn) or name a fallback chain (crt.sh).
        reason = _failure_for(http_keys or (source_key,))
        if reason:
            return Unavailable(display_name, reason, not info_only)
        return None

    if post_process is not None:
        # WHOIS: convert datetimes → ISO before storage, compute score
        # from the original (pre-serialisation) record.
        data, source_score = post_process(data)
    else:
        source_score = scorer(data) if scorer is not None else 0

    database.add_enrichment(ioc_id, source_key, data, source_score)
    return (display_name, data, source_score, not info_only)


# ---------------------------------------------------------------------------
# Source tiers: scarce sources are asked only when it can change the answer
# ---------------------------------------------------------------------------
#
#   tier 0   local: cache, own blocklist, downloaded lists (Tor, Feodo, KEV)
#   tier 1   generous APIs: everything not named below
#   tier 2   scarce: a quota small enough that a day's lookups can use it up
#
# Tiers 0 and 1 always run. A tier-2 source is asked only when its answer can
# still matter, or when the caller asks for everything (``deep``). A fresh
# cached answer is tier 0 whatever its source: it is always used.
#
# The two kinds of scarce source need different rules:
#
#   judge     gives a score. The composite is monotone (more evidence never
#             lowers it), so once the free sources put an indicator in the
#             top tier the scarce judge cannot change the verdict.
#   context   describes (ports, banners, certificates), never scores. Worth
#             its quota only for an indicator somebody will investigate.
SCARCE_SOURCES: dict[str, str] = {
    'virustotal': 'judge',      # 4 a minute, 500 a day on the free tier
    'censys': 'context',        # 250 a month on the free tier
}
_SETTLED_SCORE = next(floor for floor, label in score.RISK_TIERS if label == 'Critical')
_WORTH_CONTEXT_SCORE = next(floor for floor, label in score.RISK_TIERS if label == 'Medium')

# A scarce judge waits this long for the free sources, then is asked anyway:
# one slow free source must not hold the whole lookup back.
_JUDGE_GRACE_S = 5.0

# Per-call "ask every source" switch (``--deep``, ``deep=true``).
deep_ctx: ContextVar[bool] = ContextVar("deep_ctx", default=False)
# Scarce sources not asked during the current indicator's run:
# ``{display_name: reason}``. Fresh per indicator; ``None`` outside a run.
held_ctx: ContextVar[dict[str, str] | None] = ContextVar("held_ctx", default=None)


def spend_policy() -> str:
    """``staged`` (default) or ``full``, from ``SPEND_POLICY``.

    ``full`` asks every source at once, as before source tiers existed.
    """
    return 'full' if os.getenv("SPEND_POLICY", "").strip().lower() == 'full' else 'staged'


def _staging_enabled() -> bool:
    # With ``only`` the caller named the sources to ask: nothing is held back.
    return spend_policy() == 'staged' and not deep_ctx.get() and only_ctx.get() is None


# ---------------------------------------------------------------------------
# ``only``: ask the named sources, take the rest from the cache
# ---------------------------------------------------------------------------

# Every source a lookup can run, by the name results carry.
SOURCE_NAMES: tuple[str, ...] = (
    'VirusTotal', 'AbuseIPDB', 'TOR', 'Shodan', 'IPQS', 'IPinfo', 'rDNS', 'PDNS', 'Censys',
    'AbstractAPI', 'GreyNoise', 'URLhaus', 'ThreatFox', 'OTX', 'URLscan', 'Pulsedive',
    'MalwareBazaar', 'URL', 'Email', 'YARAify', 'Feodo', 'SSLBL', 'crt.sh', 'WHOIS', 'ASN',
    'NVD', 'EPSS', 'KEV',
)
# Checked on this machine (downloaded lists, the indicator's own shape). The
# indicator never leaves it; at most a public list is downloaded again. So
# ``only`` never switches them off.
LOCAL_SOURCES = frozenset({'TOR', 'Feodo', 'SSLBL', 'KEV', 'URL', 'Email'})
_SOURCE_ALIASES = {'vt': 'VirusTotal', 'crtsh': 'crt.sh', 'bazaar': 'MalwareBazaar'}

# The sources named for the current call, lower-cased; ``None`` = all of them.
only_ctx: ContextVar[frozenset[str] | None] = ContextVar("only_ctx", default=None)


def resolve_only(names: Any) -> tuple[list[str], list[str]]:
    """``(known source names, names nobody knows)`` from a list or a comma-separated string."""
    if isinstance(names, str):
        names = names.split(',')
    by_lower = {name.lower(): name for name in SOURCE_NAMES}
    known: list[str] = []
    unknown: list[str] = []
    for raw in names or ():
        word = str(raw).strip()
        if not word:
            continue
        name = by_lower.get(_SOURCE_ALIASES.get(word.lower(), word).lower())
        if name is None:
            unknown.append(word)
        elif name not in known:
            known.append(name)
    return known, unknown


def _left_out(display_name: str) -> bool:
    """True when ``only`` is set and this source was not named (and is not local)."""
    only = only_ctx.get()
    return only is not None and display_name not in LOCAL_SOURCES and display_name.lower() not in only


def _cached_source(
    ioc_id: int, source_key: str, display_name: str, info_only: bool,
) -> _SourceResult | None:
    """The fresh cached answer of one source, or ``None``. Never fetches."""
    if no_cache_ctx.get():
        return None
    cached = database.get_latest_enrichment(ioc_id, source_key)
    if cached and not should_refresh(cached['timestamp']):
        return (display_name, json.loads(cached['data']), cached['score'], not info_only)
    return None


class _SpendTurns:
    """Batch-wide: scarce requests reach the rate limiter in spend order.

    The limiter serves its *queue* by priority, but a bucket that still has
    tokens serves whoever arrives first, and with source tiers an indicator
    arrives only once its free sources are done. Without this, the first
    tokens of a batch would go to the indicators with the fastest free
    sources, not to the ones :data:`SPEND_PRIORITY` puts first.

    Every indicator of the batch holds one turn. A scarce judge may go to
    the limiter once every indicator of a higher rank has decided: asked,
    answered from cache, held back, or finished.
    """

    def __init__(self, priorities: list[int]) -> None:
        self._open: dict[int, int] = {}
        for priority in priorities:
            self._open[priority] = self._open.get(priority, 0) + 1
        self._waiters: list[asyncio.Future[None]] = []

    def turn(self, priority: int) -> _SpendTurn:
        return _SpendTurn(self, priority)

    def _blocked(self, priority: int) -> bool:
        return any(count > 0 for rank, count in self._open.items() if rank < priority)

    def _decided(self, priority: int) -> None:
        self._open[priority] = self._open.get(priority, 0) - 1
        waiters, self._waiters = self._waiters, []
        for waiter in waiters:
            if not waiter.done():
                waiter.set_result(None)

    async def _wait(self, priority: int) -> None:
        waited = False
        while self._blocked(priority):
            waited = True
            waiter: asyncio.Future[None] = asyncio.get_running_loop().create_future()
            self._waiters.append(waiter)
            await waiter
        if waited and _SPEND_STAGGER_S > 0:
            # The rank above has only just started its request: give its
            # worker thread time to reach the bucket first.
            await asyncio.sleep(_SPEND_STAGGER_S)


class _SpendTurn:
    """One indicator's place in a batch's spend order. ``release`` is idempotent."""

    def __init__(self, turns: _SpendTurns, priority: int) -> None:
        self._turns = turns
        self._priority = priority
        self._released = False

    async def wait(self) -> None:
        await self._turns._wait(self._priority)

    def release(self) -> None:
        if not self._released:
            self._released = True
            self._turns._decided(self._priority)


# The current indicator's turn in a batch; ``None`` for a single lookup.
turn_ctx: ContextVar[_SpendTurn | None] = ContextVar("turn_ctx", default=None)


class _SpendGate:
    """Holds one indicator's scarce sources back until the free ones have spoken.

    Lives on the event loop: all state changes happen between awaits, so no
    lock is needed. Every watched task reports in a ``finally``, so a
    cancelled or crashed source can never leave a scarce one waiting.
    """

    def __init__(self, value: str, ioc_type: str) -> None:
        self._scores: list[tuple[str, int]] = []
        self._judges_left = 0           # free sources that give a score
        self._scarce_judges_left = 0
        self._sealed = False
        self._waiters: list[asyncio.Future[None]] = []
        self._turn = turn_ctx.get()
        with contextlib.suppress(Exception):
            if userlists.block_hit(value, ioc_type) is not None:
                self._scores.append((userlists.BLOCK_SOURCE, 100))

    def interim(self) -> int:
        """Composite of what has answered so far. Only ever rises."""
        return int(score.calculate_final_risk(self._scores)) if self._scores else 0

    def seal(self) -> None:
        """No more sources will be added."""
        self._sealed = True
        self._wake()

    def free(self, name: str, coro: Any) -> Any:
        """Watch a tier 0-1 source. Descriptive ones never score: not waited for."""
        if name in score.DESCRIPTIVE_MODULES:
            return coro
        self._judges_left += 1
        return self._watch(coro)

    def scarce(self, name: str, kind: str, cached: Callable[[], Any], run: Callable[[], Any]) -> Any:
        judge = kind == 'judge'
        if judge:
            self._scarce_judges_left += 1
        return self._scarce(name, judge, cached, run)

    async def _watch(self, coro: Any) -> Any:
        item: Any = None
        try:
            item = await coro
            return item
        finally:
            self._judges_left -= 1
            self._note(item)

    async def _scarce(self, name: str, judge: bool, cached: Callable[[], Any], run: Callable[[], Any]) -> Any:
        item: Any = None
        turn = self._turn if judge else None
        try:
            item = await asyncio.to_thread(cached)
            if item is None:
                reason = await self._verdict(judge)
                if reason is not None:
                    ledger = held_ctx.get()
                    if ledger is not None:
                        ledger[name] = reason
                    return None
                if turn is not None:
                    await turn.wait()
                request = asyncio.ensure_future(run())
                if turn is not None:
                    turn.release()
                item = await request
            return item
        finally:
            if turn is not None:
                turn.release()
            if judge:
                self._scarce_judges_left -= 1
            self._note(item)

    async def _verdict(self, judge: bool) -> str | None:
        """``None``: ask the source. Otherwise why it is not asked."""
        if judge:
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(
                    self._until(lambda: self.interim() >= _SETTLED_SCORE or (self._sealed and self._judges_left <= 0)),
                    _JUDGE_GRACE_S,
                )
            current = self.interim()
            if current >= _SETTLED_SCORE:
                return f"already Critical ({current}) on the free sources"
            return None
        await self._until(lambda: self.interim() >= _WORTH_CONTEXT_SCORE or (
            self._sealed and self._judges_left <= 0 and self._scarce_judges_left <= 0
        ))
        current = self.interim()
        if current >= _WORTH_CONTEXT_SCORE:
            return None
        return f"score {current} is below Medium"

    def _note(self, item: Any) -> None:
        if isinstance(item, tuple) and len(item) == 4 and item[3]:
            self._scores.append((item[0], int(item[2] or 0)))
        self._wake()

    def _wake(self) -> None:
        waiters, self._waiters = self._waiters, []
        for waiter in waiters:
            if not waiter.done():
                waiter.set_result(None)

    async def _until(self, ready: Callable[[], bool]) -> None:
        while not ready():
            waiter: asyncio.Future[None] = asyncio.get_running_loop().create_future()
            self._waiters.append(waiter)
            await waiter


# ---------------------------------------------------------------------------
# Per-source fetcher factories (each closes over `value` / `ioc_type`)
# ---------------------------------------------------------------------------


def _vt_fetcher(value: str, ioc_type: str) -> Callable[[], dict | None]:
    def _do() -> dict | None:
        if ioc_type == 'ip':
            return vt.enrich_ip(value)
        if ioc_type == 'domain':
            return vt.enrich_domain(value)
        if ioc_type == 'url':
            return vt.enrich_url(value)
        if ioc_type == 'hash':
            return vt.enrich_hash(value)
        return None
    return _do


def _vt_scorer(data: dict) -> int:
    return score.calculate_vt_score(data.get('last_analysis_stats', {}))


def _shodan_filter(data: dict) -> dict | None:
    """Treat ``{}`` / ``{'error': ...}`` as no-data so we don't persist empty rows.

    Both Shodan (`host_search`) and Censys (`host_lookup`) return an empty
    dict when no API key is configured or the IP simply isn't in the index.
    Persisting those would inflate the cache with `{}` rows that re-trigger
    a fetch on every call (because there's no useful payload to compare
    against) and clutter the per-source history view.
    """
    if not isinstance(data, dict) or not data or 'error' in data:
        return None
    return data


def _pdns_filter(data: dict) -> dict | None:
    """Persist PDNS soft-fails (``{}``) but reject hard errors.

    PDNS (``modules/pdns.py``) is documented to return ``{}`` on a
    soft-fail — empty PDNS record, rate-bucket starvation, malformed
    upstream JSON. The orchestrator deliberately caches that empty
    dict so we don't refetch the same dead IP every call; the cache
    short-circuit pattern checks for "row exists", not "row has keys".

    Previously PDNS shared :func:`_shodan_filter`, which discards any
    falsy / error dict. That defeated the soft-fail caching: a quiet
    IP would refetch on every enrichment, burning the (very tight)
    free-tier quota. Use this dedicated filter instead — it keeps
    ``{}`` but rejects ``{"error": ...}`` payloads so an explicit
    error from the upstream doesn't pollute the cache.
    """
    if data is None:
        return None
    if not isinstance(data, dict):
        return None
    if 'error' in data:
        return None
    return data


def _ipqs_scorer(data: dict) -> int:
    return data.get('fraud_score', 0) if isinstance(data, dict) else 0


def _urlhaus_fetcher(value: str, ioc_type: str) -> Callable[[], dict | None]:
    def _do() -> dict | None:
        if ioc_type == 'url':
            return urlhaus.enrich_url(value)
        return urlhaus.enrich_host(value)
    return _do


def _ct_fetch(value: str) -> dict | None:
    """Certificate-transparency lookup: ctlogs.dev, then crt.sh.

    ctlogs answers in ~50 ms with a 90-day window; crt.sh is all-time but
    502s on large zones and is slow. Try the fast one, fall back to the
    old one, tag the result so the UI can say which backend answered.
    """
    data = ctlogs.enrich_domain(value)
    if data is not None:
        return data
    data = crtsh.enrich_domain(value)
    if data is not None:
        data.setdefault("provider", "crt.sh")
    return data


def _whois_post_process(data: dict) -> tuple[dict, int]:
    """Serialise datetime fields → ISO strings; compute score from creation_date."""
    serializable_whois: dict[str, Any] = {}
    for key, val in data.items():
        if isinstance(val, datetime):
            serializable_whois[key] = val.isoformat()
        elif isinstance(val, list):
            serializable_whois[key] = [
                x.isoformat() if isinstance(x, datetime) else x for x in val
            ]
        else:
            serializable_whois[key] = val
    whois_score = score.calculate_whois_score(data.get('creation_date'))
    return serializable_whois, whois_score


# ---------------------------------------------------------------------------
# Tor — special: list lookup, no HTTP, no per-source DB cache row.
# ---------------------------------------------------------------------------


def _tor_check(value: str) -> _SourceResult | Unavailable | None:
    """Tor exit-node check. Local file lookup, kept on the thread pool for
    parity with the other sources (cheap, but predictable scheduling).
    """
    try:
        is_tor = tor.is_tor_node(value)
    except Exception as exc:
        return Unavailable('TOR', f"exception:{type(exc).__name__}")
    if not is_tor:
        # A miss is only trustworthy if the exit-node list could be refreshed.
        reason = http.failure_reason(tor._SOURCE)
        if reason and not tor.cache_present():
            return Unavailable('TOR', reason)
        return None
    return ('TOR', {'is_tor': True}, 100, True)


# ---------------------------------------------------------------------------
# VT → OTX failover helper
# ---------------------------------------------------------------------------


def _apply_vt_otx_failover(
    value: str,
    ioc_type: str,
    ioc_id: int,
    results: dict[str, Any],
    scores: list[tuple[str, int]],
    planned_sources: set[str],
) -> None:
    """Patch the per-IOC result dict with the VT→OTX failover annotation.

    Called only when ``core.http`` has flagged ``virustotal`` as rate-
    limited during the just-completed fan-out, failover is enabled, and
    the IOC type overlaps with OTX coverage.

    Behaviour:

    * If OTX wasn't in the planned task list, run it synchronously now
      and stuff the result into ``results`` / ``scores`` as if it had
      been there all along (so the rest of the composite formula sees a
      uniform shape).
    * Stamp a ``fallback_used`` field on the ``VirusTotal`` **outer
      entry** (the dict that wraps ``data``), not on ``data`` itself.
      The ``data`` payload may be a reference shared with the SQLite
      cache (via ``json.loads`` on a cache hit) or with sibling
      enrichment fan-outs — mutating it in place would either be lost
      on the next cache hit (re-decoded fresh from JSON) or
      cross-contaminate other consumers of the same dict. Hanging the
      annotation off the outer entry keeps the cached payload pristine
      while still surfacing the failover in the result the analyst
      sees. When VT had no entry (its fetcher returned ``None``) we
      synthesise a placeholder so the annotation is visible.

    The function is deliberately silent on failure: any exception from
    the synchronous OTX call collapses to a no-op so the orchestrator's
    never-crash contract holds.
    """
    # 1) Make sure OTX ran. If not, run it inline now. Source key comes
    #    from the module constant so renames stay coherent across the
    #    failover, ratelimit, and ledger layers.
    if otx._SOURCE not in planned_sources:
        try:
            otx_result = _run_source(
                ioc_id, otx._SOURCE, 'OTX',
                lambda: otx.enrich(value, ioc_type),
                score.calculate_otx_score,
            )
        except Exception:
            otx_result = None
        if otx_result is not None and not isinstance(otx_result, Unavailable):
            display_name, data, src_score, contributes = otx_result
            results[display_name] = {'score': src_score, 'data': data}
            if contributes:
                scores.append((display_name, src_score))
        planned_sources.add(otx._SOURCE)

    # 2) Annotate the VT entry on the outer wrapper. If VT silently
    #    dropped (no row in results), create a placeholder so the
    #    annotation is visible.
    vt_entry = results.get('VirusTotal')
    if vt_entry is None:
        results['VirusTotal'] = {
            'score': 0,
            'data': {'rate_limited': True},
            'fallback_used': otx._SOURCE,
        }
    else:
        # Annotate the wrapper, NOT the cached ``data`` dict. This keeps
        # the next cache hit clean and avoids leaking a per-run flag
        # back into long-lived storage.
        vt_entry['fallback_used'] = otx._SOURCE


# ---------------------------------------------------------------------------
# Async orchestrator
# ---------------------------------------------------------------------------


async def enrich_ioc_async(
    value: str,
    ioc_type: str,
    *,
    no_cache: bool = False,
    wait: float | None = None,
    deep: bool = False,
    only: Any = None,
) -> dict:
    """Run every applicable enrichment source for ``value`` in parallel.

    Each source is delegated to :func:`asyncio.to_thread` so its blocking
    ``requests`` call runs on the default thread pool. The full batch is
    awaited with :func:`asyncio.gather(return_exceptions=True)` — any
    single-source crash is swallowed and that source is skipped, matching
    the historical "API failures return None — never crash the CLI" rule.

    Set ``no_cache=True`` to force a fresh fetch from every source,
    bypassing the SQLite cache.

    ``wait`` (seconds) lets each request queue that long for its turn at a
    rate-limited source instead of the default 30 s, so the result comes
    back complete rather than ``degraded``.

    ``deep=True`` asks the scarce sources too, whatever the free ones said
    (see ``SCARCE_SOURCES``); by default they are asked only when their
    answer can still matter, and the ones left out are listed under
    ``held``.

    ``only`` (source names, see ``SOURCE_NAMES``) asks just those sources.
    Every other one contributes its last stored answer, whatever its age,
    and is never contacted; local checks (``LOCAL_SOURCES``) always run. The
    composite is computed over all of it, and the result lists the named
    sources under ``only``. Unknown names raise ``ValueError``.
    """
    named: list[str] = []
    if only:
        named, unknown = resolve_only(only)
        if unknown or not named:
            raise ValueError(
                f"unknown source(s): {', '.join(unknown) or '(none given)'}; known: {', '.join(SOURCE_NAMES)}"
            )
    # Opportunistic cache janitor — bounded to one age-prune per process per
    # workspace per day. Silent on failure so this can't break enrichment.
    maybe_auto_prune()

    no_cache_token = no_cache_ctx.set(no_cache) if no_cache else None
    priority_token = ratelimit.priority_ctx.set(spend_priority(ioc_type))
    patience_token = http.patience_ctx.set(float(wait)) if wait and wait > 0 else None
    deep_token = deep_ctx.set(True) if deep else None
    only_token = only_ctx.set(frozenset(name.lower() for name in named)) if named else None
    # Fresh rate-limit ledger for this fan-out. Any module hitting a 429
    # via core.http will record its source key here; the failover hook
    # in _enrich_ioc_inner reads the ledger after gather.
    ledger_token = http.rate_limited_ctx.set(set())
    failures_token = http.failures_ctx.set({})
    try:
        result = await _enrich_ioc_inner(value, ioc_type)
        if named and isinstance(result, dict):
            result['only'] = named
        return result
    finally:
        http.rate_limited_ctx.reset(ledger_token)
        http.failures_ctx.reset(failures_token)
        ratelimit.priority_ctx.reset(priority_token)
        if only_token is not None:
            only_ctx.reset(only_token)
        if deep_token is not None:
            deep_ctx.reset(deep_token)
        if patience_token is not None:
            http.patience_ctx.reset(patience_token)
        if no_cache_token is not None:
            no_cache_ctx.reset(no_cache_token)


# Sources that describe rather than judge: their incidental scores must not
# feed a composite recomputed outside ``_run_source``'s ``contributes`` flag.
_CONTEXT_MODULES = frozenset({"Shodan", "IPinfo", "Censys", "rDNS", "PDNS", "ASN", "crt.sh", "Allowlist"})


def _stamp_derived(result: dict, ioc_id: int) -> dict:
    """Set the fields derived from the final module set, in place.

    ``opinions`` (reputation sources with a record), ``risk_tier`` (which
    reads Unknown when nobody has one) and ``classes`` (what the indicator
    is: Tor exit, scanner, CDN ...). Called again whenever modules are
    folded in afterwards, so the fields always describe what is returned.
    """
    modules = result.get('modules') or {}
    opinions = score.count_opinions(modules)
    result['opinions'] = opinions
    result['risk_tier'] = score.risk_tier(result.get('final_score'), opinions)
    result['classes'] = classify.classify(result.get('type'), modules)
    with contextlib.suppress(Exception):
        database.set_last_opinions(ioc_id, opinions)
    return result


def _url_host_floor_enabled() -> bool:
    """``URL_HOST_FLOOR=0`` turns the host lookup for URLs off (default on)."""
    return os.getenv("URL_HOST_FLOOR", "1").strip().lower() not in {"0", "false", "no", "off"}


async def _with_url_host(result: dict, ioc_id: int) -> dict:
    """A URL never scores below its host.

    Reputation mostly exists for hosts: a phishing URL minted an hour ago is
    unknown everywhere while its domain is already listed. The host is
    enriched (and cached) as an indicator in its own right and its composite
    is carried into the URL's result as the ``Host`` module; the URL's final
    score becomes the higher of the two. The host's sources are not copied
    in, so nothing is counted twice.

    An allowlisted or internal host contributes nothing. If the host lookup
    was degraded, so is the URL's result: its floor may be understated, and
    the score is not written to history.

    Expects a result finalised with ``defer_score=True`` and writes the
    score exactly once, whichever way it returns.
    """
    result = dict(result)
    own_ok = bool(result.pop('_score_ok', False))

    def keep_own() -> dict:
        if own_ok:
            with contextlib.suppress(Exception):
                database.update_last_score(
                    ioc_id, int(result.get('final_score') or 0), score.SCORE_VERSION,
                )
        return result

    if result.get('allowlisted') or not _url_host_floor_enabled():
        return keep_own()
    host = ((result.get('modules', {}).get('URL') or {}).get('data') or {}).get('host')
    if not host:
        try:
            host = urlparse(str(result.get('ioc') or '')).hostname
        except ValueError:
            host = None
    if not host:
        return keep_own()
    host = str(host).lower().rstrip('.')
    host_type = parser.detect_type(host)
    if host_type not in ('ip', 'domain'):
        return keep_own()
    try:
        host_result = await _enrich_ioc_inner(host, host_type)
    except Exception:  # noqa: BLE001 - the URL's own analysis still stands
        return keep_own()
    host_score = int(host_result.get('final_score') or 0)
    modules = dict(result.get('modules') or {})
    modules['Host'] = {
        'score': host_score,
        'data': {
            'host': host,
            'type': host_type,
            'tier': score.result_tier(host_result),
            'opinions': int(host_result.get('opinions') or 0),
            'allowlisted': bool(host_result.get('allowlisted')),
            'degraded': bool(host_result.get('degraded')),
        },
    }
    final_score = max(int(result.get('final_score') or 0), host_score)
    unavailable = {**(host_result.get('unavailable') or {}), **(result.get('unavailable') or {})}
    # Scarce sources not asked for the host count for the URL too: its
    # score leans on the host's.
    held = {**(host_result.get('held') or {}), **(result.get('held') or {})}
    if own_ok and not host_result.get('degraded'):
        with contextlib.suppress(Exception):
            database.update_last_score(ioc_id, final_score, score.SCORE_VERSION)
    with contextlib.suppress(Exception):
        database.set_last_unavailable(ioc_id, unavailable)
    with contextlib.suppress(Exception):
        database.set_last_held(ioc_id, held)
    return _stamp_derived({
        **result,
        'modules': modules,
        'final_score': final_score,
        'via_host': host,
        'degraded': bool(unavailable),
        'unavailable': unavailable,
        'held': held,
    }, ioc_id)


async def _with_email_domain(result: dict, ioc_id: int) -> dict:
    """Fold the reputation of an e-mail address's domain into its result.

    No source takes an e-mail address, but nearly everything known about a
    sender is known about its domain. Addresses on free mailbox providers
    are left alone: gmail.com's reputation says nothing about one mailbox.
    The domain is enriched (and cached) as an indicator in its own right;
    its modules are then copied in, the address's own ``Email`` module kept.
    """
    info = (result.get('modules', {}).get('Email') or {}).get('data') or {}
    domain = info.get('domain')
    if not domain or not info.get('enrich_domain'):
        return result
    try:
        dom = await _enrich_ioc_inner(domain, 'domain')
    except Exception:  # noqa: BLE001 - the address's own analysis still stands
        return result
    modules = dict(result.get('modules') or {})
    for name, entry in (dom.get('modules') or {}).items():
        modules.setdefault(name, entry)
    scores = [
        (name, int(entry.get('score') or 0)) for name, entry in modules.items()
        if isinstance(entry, dict) and name not in _CONTEXT_MODULES
    ]
    final_score = score.calculate_final_risk(scores)
    unavailable = {**(dom.get('unavailable') or {}), **(result.get('unavailable') or {})}
    held = {**(dom.get('held') or {}), **(result.get('held') or {})}
    if not dom.get('degraded') and not result.get('degraded'):
        with contextlib.suppress(Exception):
            database.update_last_score(ioc_id, final_score, score.SCORE_VERSION)
    with contextlib.suppress(Exception):
        database.set_last_unavailable(ioc_id, unavailable)
    with contextlib.suppress(Exception):
        database.set_last_held(ioc_id, held)
    return _stamp_derived({
        **result,
        'modules': modules,
        'final_score': final_score,
        'via_domain': domain,
        'degraded': bool(unavailable),
        'unavailable': unavailable,
        'held': held,
    }, ioc_id)


async def _enrich_ioc_inner(value: str, ioc_type: str) -> dict:
    # Canonicalise the value for types that require it (currently just
    # CVE → uppercased) so the DB cache key, the per-source lookups,
    # and the returned ``ioc`` field all agree on one shape.
    value = parser.normalize_value(value, ioc_type)

    # Allowlist short-circuit — skip every external source for known-internal
    # / trusted IOCs. Saves API quota on bulk enrichment of corp ranges.
    # The result still flows through the same shape (modules dict) so output
    # adapters (CSV/STIX/MD) treat it uniformly.
    allow_hit = allowlist.is_allowlisted(value, ioc_type) or userlists.allow_hit(value, ioc_type)
    if allow_hit is not None:
        return {
            'ioc': value,
            'type': ioc_type,
            'modules': {'Allowlist': {'score': 0, 'data': allow_hit}},
            'final_score': 0,
            'allowlisted': True,
        }

    ioc_id = database.add_or_update_ioc(value, ioc_type)
    # A fresh "not asked" ledger for this indicator. A URL's host and an
    # e-mail's domain run through here again and get their own.
    held_token = held_ctx.set({})
    try:
        tasks, planned_sources = _build_enrich_tasks(value, ioc_type, ioc_id)

        raw_results = await asyncio.gather(
            *(coro for _, coro in tasks), return_exceptions=True,
        )
        results, scores, unavailable = _collect_raw_results(raw_results)
        final = _finalize_enrich(
            value, ioc_type, ioc_id, results, scores, planned_sources,
            unavailable=unavailable, defer_score=ioc_type == 'url',
        )
    finally:
        held_ctx.reset(held_token)
    if ioc_type == 'email':
        return await _with_email_domain(final, ioc_id)
    if ioc_type == 'url':
        return await _with_url_host(final, ioc_id)
    return final


def _build_enrich_tasks(
    value: str, ioc_type: str, ioc_id: int
) -> tuple[list[tuple[str, Any]], set[str]]:
    """Construct the per-source ``asyncio.to_thread`` task list.

    Pulled out of ``_enrich_ioc_inner`` so the streaming variant
    (``enrich_ioc_stream``) can reuse the same fan-out without duplicating
    the ~200-line block of if/append routing.

    Returns ``(tasks, planned_sources)`` where ``tasks`` is a list of
    ``(display_name, awaitable)`` tuples. The display name is the same
    one the inner ``_run_source`` returns on success — preserving it
    alongside the awaitable lets the streaming path emit a ``skipped``
    event when a source returns ``None`` (no data / API key missing),
    keeping the dashboard's landed/total counter honest.

    ``planned_sources`` is the set of source keys that were scheduled —
    the failover hook reads it to know whether OTX needs to be kicked
    off because VT was rate-limited.
    """
    tasks: list[tuple[str, Any]] = []
    planned_sources: set[str] = set()
    # Source tiers: with staging on, scarce sources wait for the free ones.
    gate = _SpendGate(value, ioc_type) if _staging_enabled() else None

    def _add(name: str, coro: Any) -> None:
        tasks.append((name, gate.free(name, coro) if gate is not None else coro))

    def _add_scarce(name: str, source_key: str, run: Callable[[], Any], *, info_only: bool = False) -> None:
        if gate is None:
            tasks.append((name, run()))
            return
        tasks.append((name, gate.scarce(
            name, SCARCE_SOURCES[source_key],
            lambda: _cached_source(ioc_id, source_key, name, info_only), run,
        )))

    # --- VirusTotal — all IOC types ---
    # Source key comes from the module constant so a rename in
    # ``modules/vt.py`` propagates here without a silent miss in the
    # failover ledger check below. Scarce (tier 2) for the types it covers;
    # for the rest its fetcher answers ``None`` without a request.
    def _vt_task() -> Any:
        return asyncio.to_thread(
            _run_source, ioc_id, vt._SOURCE, 'VirusTotal',
            _vt_fetcher(value, ioc_type), _vt_scorer,
        )

    if ioc_type in ('ip', 'domain', 'url', 'hash'):
        _add_scarce('VirusTotal', vt._SOURCE, _vt_task)
    else:
        _add('VirusTotal', _vt_task())
    planned_sources.add(vt._SOURCE)

    # --- AbuseIPDB — IP only ---
    if ioc_type == 'ip':
        _add('AbuseIPDB', asyncio.to_thread(
            _run_source, ioc_id, 'abuseipdb', 'AbuseIPDB',
            lambda: abuseipdb.enrich_ip(value),
            score.calculate_abuseipdb_score,
        ))

    # --- Tor exit-node — IP only (no DB cache; matches historical behaviour) ---
    if ioc_type == 'ip':
        _add('TOR', asyncio.to_thread(_tor_check, value))

    # --- Shodan — IP only (info-only score; error-dict → None) ---
    if ioc_type == 'ip':
        _add('Shodan', asyncio.to_thread(
            _run_source, ioc_id, 'shodan', 'Shodan',
            lambda: shodan_mod.host_search(value),
            None,
            info_only=True,
            cache_filter=_shodan_filter,
        ))

    # --- IPQualityScore — IP only ---
    if ioc_type == 'ip':
        _add('IPQS', asyncio.to_thread(
            _run_source, ioc_id, 'ipqs', 'IPQS',
            lambda: ip_quality_score.enrich_ip(value),
            _ipqs_scorer,
        ))

    # --- IPinfo — IP only (info-only) ---
    if ioc_type == 'ip':
        _add('IPinfo', asyncio.to_thread(
            _run_source, ioc_id, 'ipinfo', 'IPinfo',
            lambda: ipinfo_mod.enrich_ip(value),
            None,
            info_only=True,
        ))

    # --- Reverse DNS (PTR) — IP only (info-only, stdlib lookup) ---
    if ioc_type == 'ip':
        _add('rDNS', asyncio.to_thread(
            _run_source, ioc_id, 'rdns', 'rDNS',
            lambda: rdns.enrich_ip(value),
            None,
            info_only=True,
        ))

    # --- Passive DNS first-seen / IP age — IP only (info-only, Mnemonic free) ---
    # ``pdns.enrich_ip`` returns ``{}`` on soft-fail. Persist that empty
    # row via :func:`_pdns_filter` so the cache short-circuits the next
    # call — the previous ``_shodan_filter`` wiring discarded ``{}`` and
    # forced a fresh upstream hit every time, burning the free-tier quota.
    if ioc_type == 'ip':
        _add('PDNS', asyncio.to_thread(
            _run_source, ioc_id, 'pdns', 'PDNS',
            lambda: pdns.enrich_ip(value),
            score.calculate_pdns_score,
            info_only=True,
            cache_filter=_pdns_filter,
        ))

    # --- Censys Hosts v2 — IP only (info-only; deeper banners, JARM, cert chain, OS) ---
    # Scarce (tier 2, 250 lookups a month): fetched for an IP that scores
    # Medium or higher, or on a deep lookup.
    if ioc_type == 'ip':
        _add_scarce('Censys', 'censys', lambda: asyncio.to_thread(
            _run_source, ioc_id, 'censys', 'Censys',
            lambda: censys.host_lookup(value),
            None,
            info_only=True,
            cache_filter=_shodan_filter,
        ), info_only=True)

    # --- AbstractAPI — IP only (anonymisation flags) ---
    if ioc_type == 'ip':
        _add('AbstractAPI', asyncio.to_thread(
            _run_source, ioc_id, 'abstract', 'AbstractAPI',
            lambda: abstract_api.enrich_ip(value),
            score.calculate_abstract_score,
        ))

    # --- GreyNoise — IP only ---
    if ioc_type == 'ip':
        _add('GreyNoise', asyncio.to_thread(
            _run_source, ioc_id, 'greynoise', 'GreyNoise',
            lambda: greynoise.enrich_ip(value),
            score.calculate_greynoise_score,
        ))

    # --- URLhaus — URL / domain / IP ---
    if ioc_type in ('url', 'domain', 'ip'):
        _add('URLhaus', asyncio.to_thread(
            _run_source, ioc_id, 'urlhaus', 'URLhaus',
            _urlhaus_fetcher(value, ioc_type),
            score.calculate_urlhaus_score,
        ))

    # --- ThreatFox — IP / domain / URL / hash ---
    if ioc_type in ('ip', 'domain', 'url', 'hash'):
        _add('ThreatFox', asyncio.to_thread(
            _run_source, ioc_id, 'threatfox', 'ThreatFox',
            lambda: threatfox.enrich(value),
            score.calculate_threatfox_score,
        ))

    # --- AlienVault OTX — IP / domain / URL / hash ---
    if ioc_type in ('ip', 'domain', 'url', 'hash'):
        _add('OTX', asyncio.to_thread(
            _run_source, ioc_id, otx._SOURCE, 'OTX',
            lambda: otx.enrich(value, ioc_type),
            score.calculate_otx_score,
        ))
        planned_sources.add(otx._SOURCE)

    # --- URLscan.io — IP / domain / URL ---
    if ioc_type in ('ip', 'domain', 'url'):
        _add('URLscan', asyncio.to_thread(
            _run_source, ioc_id, 'urlscan', 'URLscan',
            lambda: urlscan.enrich(value, ioc_type),
            score.calculate_urlscan_score,
        ))

    # --- Pulsedive — IP / domain / URL (free, no key required) ---
    if ioc_type in ('ip', 'domain', 'url'):
        _add('Pulsedive', asyncio.to_thread(
            _run_source, ioc_id, 'pulsedive', 'Pulsedive',
            lambda: pulsedive.enrich(value, ioc_type),
            score.calculate_pulsedive_score,
        ))

    # --- MalwareBazaar — hash only ---
    if ioc_type == 'hash':
        _add('MalwareBazaar', asyncio.to_thread(
            _run_source, ioc_id, 'malwarebazaar', 'MalwareBazaar',
            lambda: malwarebazaar.enrich_hash(value),
            score.calculate_malwarebazaar_score,
        ))

    # --- Local structure analysis — URL and e-mail (no network) ---
    if ioc_type == 'url':
        _add('URL', asyncio.to_thread(
            _run_source, ioc_id, 'urlinfo', 'URL',
            lambda: urlinfo.analyse_url(value),
            score.calculate_structure_score,
        ))
    if ioc_type == 'email':
        _add('Email', asyncio.to_thread(
            _run_source, ioc_id, 'email', 'Email',
            lambda: urlinfo.analyse_email(value),
            score.calculate_structure_score,
        ))

    # --- YARAify — hash only (YARA / ClamAV matches on the file) ---
    if ioc_type == 'hash':
        _add('YARAify', asyncio.to_thread(
            _run_source, ioc_id, 'yaraify', 'YARAify',
            lambda: yaraify.enrich_hash(value),
            score.calculate_yaraify_score,
        ))

    # --- abuse.ch Feodo Tracker — IP only (botnet C2 blocklist) ---
    if ioc_type == 'ip':
        _add('Feodo', asyncio.to_thread(
            _run_source, ioc_id, 'feodo', 'Feodo',
            lambda: feodo.enrich_ip(value),
            score.calculate_feodo_score,
        ))

    # --- abuse.ch SSL Blacklist — hash only (SHA-1 cert fingerprints) ---
    if ioc_type == 'hash':
        _add('SSLBL', asyncio.to_thread(
            _run_source, ioc_id, 'sslbl', 'SSLBL',
            lambda: sslbl.enrich_hash(value),
            score.calculate_sslbl_score,
        ))

    # --- Certificate transparency — domain only. ctlogs.dev first, crt.sh
    #     fallback; same output shape, same cache key / display name. ---
    if ioc_type == 'domain':
        _add('crt.sh', asyncio.to_thread(
            _run_source, ioc_id, 'crtsh', 'crt.sh',
            lambda: _ct_fetch(value),
            score.calculate_crtsh_score,
            http_keys=('crtsh',),
        ))

    # --- WHOIS — domain only (datetime serialisation hook) ---
    if ioc_type == 'domain':
        _add('WHOIS', asyncio.to_thread(
            _run_source, ioc_id, 'whois', 'WHOIS',
            lambda: whois_mod.get_whois_data(value),
            None,
            post_process=_whois_post_process,
        ))

    # --- ASN enrichment via bgpview.io (info-only score) ---
    if ioc_type == 'asn':
        _add('ASN', asyncio.to_thread(
            _run_source, ioc_id, 'asn_bgpview', 'ASN',
            lambda: asn_mod.enrich(value),
            score.calculate_asn_score,
            info_only=True,
            http_keys=('asn',),
        ))

    # --- CVE enrichment fan-out: NVD + EPSS + CISA KEV ---
    # All three share the per-source DB cache (24 h TTL via should_refresh)
    # so a repeated query within the day doesn't refetch. KEV additionally
    # caches the full catalog on disk at ioc_tool/data/cisa_kev.json
    # (see ioc_tool.modules.kev) — that's a second layer below the DB row.
    if ioc_type == 'cve':
        _add('NVD', asyncio.to_thread(
            _run_source, ioc_id, 'nvd', 'NVD',
            lambda: nvd.enrich_cve(value),
            score.calculate_nvd_score,
        ))
        _add('EPSS', asyncio.to_thread(
            _run_source, ioc_id, 'epss', 'EPSS',
            lambda: epss.enrich_cve(value),
            score.calculate_epss_score,
        ))
        _add('KEV', asyncio.to_thread(
            _run_source, ioc_id, 'kev', 'KEV',
            lambda: kev.get_kev_entry(value),
            score.calculate_kev_score,
        ))

    if gate is not None:
        gate.seal()
    return tasks, planned_sources


def _collect_raw_results(
    raw_results: list,
) -> tuple[dict[str, Any], list[tuple[str, int]], list[Unavailable]]:
    """Reduce ``asyncio.gather(return_exceptions=True)`` output to
    ``(results, scores, unavailable)``.

    ``None`` = the source answered "no hit" and is dropped. An
    :class:`Unavailable` = the source never answered; it is collected so the
    result can be flagged ``degraded``. A bare exception here can only come
    from the task machinery itself (the fetcher's own exceptions are already
    converted by ``_run_source``) and is dropped.
    """
    results: dict[str, Any] = {}
    scores: list[tuple[str, int]] = []
    unavailable: list[Unavailable] = []
    for item in raw_results:
        if isinstance(item, BaseException) or item is None:
            continue
        if isinstance(item, Unavailable):
            unavailable.append(item)
            continue
        display_name, data, src_score, contributes = item
        results[display_name] = {'score': src_score, 'data': data}
        if contributes:
            scores.append((display_name, src_score))
    return results, scores, unavailable


def _finalize_enrich(
    value: str,
    ioc_type: str,
    ioc_id: int,
    results: dict[str, Any],
    scores: list[tuple[str, int]],
    planned_sources: set[str],
    unavailable: list[Unavailable] | None = None,
    *,
    defer_score: bool = False,
) -> dict:
    """Apply VT→OTX failover + heuristics + composite score; return final shape.

    ``defer_score=True`` leaves ``last_score`` / ``score_history`` unwritten
    and reports under the private ``_score_ok`` key whether it may be
    written; the caller (``_with_url_host``) writes the final value once, so
    history never records an intermediate score.

    ``unavailable`` lists sources that never answered (see :class:`Unavailable`).
    They surface as ``degraded: true`` + ``unavailable: {name: reason}`` on the
    result; when any of them is an opinion source the composite is returned
    but **not** written to ``last_score`` / ``score_history``.

    Shared by ``_enrich_ioc_inner`` and ``enrich_ioc_stream`` so the two
    code paths produce identical output. Side-effect: stamps ``last_score``
    onto the iocs row (best-effort; failures are swallowed).
    """
    # Provider failover hook — VT 429 → OTX. Purely additive: does NOT
    # touch the score that feeds calculate_final_risk. Source key from the
    # module constant so a rename in vt.py propagates here without a miss.
    if (
        _failover_enabled()
        and ioc_type in _OTX_FAILOVER_TYPES
        and http.was_rate_limited(vt._SOURCE)
    ):
        _apply_vt_otx_failover(value, ioc_type, ioc_id, results, scores, planned_sources)

    # The user's own blocklist is a source like any other: 100 at full weight.
    # Never persisted as an enrichment row — cached views re-check the list
    # live, so removing an entry takes effect at once.
    block = userlists.block_hit(value, ioc_type)
    if block is not None:
        results[userlists.BLOCK_SOURCE] = {'score': 100, 'data': block}
        scores.append((userlists.BLOCK_SOURCE, 100))

    # Local heuristics — pure functions on data we already have. Bundled
    # under a single 'Heuristics' module entry so they surface in the output
    # without changing the per-source schema.
    heuristics_data: dict[str, Any] = {}
    heuristics_scores: list[int] = []

    if ioc_type == 'domain':
        whois_entry = results.get('WHOIS', {}).get('data') or {}
        nrd = heuristics.nrd_check(whois_entry.get('creation_date'))
        if nrd is not None:
            heuristics_data['nrd'] = nrd
            heuristics_scores.append(nrd['score'])

        dga = heuristics.dga_check(value)
        if dga is not None:
            heuristics_data['dga'] = dga
            heuristics_scores.append(dga['score'])

        typo = heuristics.typosquat_check(value)
        if typo is not None:
            heuristics_data['typosquat'] = typo
            heuristics_scores.append(typo['score'])

        tld = heuristics.tld_check(value)
        if tld is not None:
            heuristics_data['tld'] = tld
            heuristics_scores.append(tld['score'])

        idn = heuristics.idn_check(value)
        if idn is not None:
            heuristics_data['idn'] = idn
            heuristics_scores.append(idn['score'])

    if heuristics_data:
        # Strongest sub-signal wins, rather than their mean. The checks are
        # independent detectors, not repeated measurements of one quantity:
        # a domain that is a confirmed typosquat (95) is a typosquat whether
        # or not it is also newly registered. Averaging let a sub-check that
        # had nothing to say — ``nrd_check`` returns 0 for a mature domain —
        # cancel out a real detection.
        composite = max(heuristics_scores) if heuristics_scores else 0
        results['Heuristics'] = {'score': composite, 'data': heuristics_data}
        if composite > 0:
            scores.append(('Heuristics', composite))

    final_score = score.calculate_final_risk(scores)
    unavailable = unavailable or []
    opinion_missing = any(u.contributes for u in unavailable)
    with contextlib.suppress(Exception):
        database.set_last_unavailable(ioc_id, {u.display_name: u.reason for u in unavailable})
    held = dict(held_ctx.get() or {})
    with contextlib.suppress(Exception):
        database.set_last_held(ioc_id, held)
    if not opinion_missing and not defer_score:
        with contextlib.suppress(Exception):
            database.update_last_score(ioc_id, final_score, score.SCORE_VERSION)
    shaped: dict[str, Any] = {
        'ioc': value,
        'type': ioc_type,
        'modules': results,
        'final_score': final_score,
        'score_version': score.SCORE_VERSION,
        'degraded': bool(unavailable),
        'unavailable': {u.display_name: u.reason for u in unavailable},
        # Scarce sources not asked, to save quota (source tiers). Not a
        # failure: the result is complete for the verdict it gives.
        'held': held,
    }
    if defer_score:
        shaped['_score_ok'] = not opinion_missing
    return _stamp_derived(shaped, ioc_id)


async def enrich_ioc_stream(
    value: str,
    ioc_type: str,
    *,
    no_cache: bool = False,
    deep: bool = False,
):
    """Stream per-source enrichment events as each completes.

    Async generator that yields plain dicts the caller can wrap in any
    transport (SSE, NDJSON, websocket). Event types:

    * ``{'event': 'meta', 'ioc': ..., 'type': ..., 'allowlisted': bool}``
      — emitted once at start.
    * ``{'event': 'module', 'name': ..., 'entry': {'score': int, 'data': dict}}``
      — emitted as each source completes (or never, on soft-fail).
    * ``{'event': 'skipped', 'name': ...}`` — the source had nothing, did
      not answer (``reason``), or was not asked to save quota (``held``).
    * ``{'event': 'final', 'result': <shaped enrichment dict>}``
      — emitted once after all sources resolved + heuristics + composite.

    The shape of the final ``result`` matches :func:`enrich_ioc_async`'s
    return value so the dashboard reshape path stays identical.
    """
    maybe_auto_prune()
    no_cache_token = no_cache_ctx.set(no_cache) if no_cache else None
    ledger_token = http.rate_limited_ctx.set(set())
    failures_token = http.failures_ctx.set({})
    priority_token = ratelimit.priority_ctx.set(spend_priority(ioc_type))
    deep_token = deep_ctx.set(True) if deep else None
    held_ledger: dict[str, str] = {}
    held_token = held_ctx.set(held_ledger)
    try:
        value = parser.normalize_value(value, ioc_type)

        allow_hit = allowlist.is_allowlisted(value, ioc_type) or userlists.allow_hit(value, ioc_type)
        if allow_hit is not None:
            shaped = {
                'ioc': value,
                'type': ioc_type,
                'modules': {'Allowlist': {'score': 0, 'data': allow_hit}},
                'final_score': 0,
                'allowlisted': True,
            }
            yield {'event': 'meta', 'ioc': value, 'type': ioc_type, 'allowlisted': True}
            yield {'event': 'final', 'result': shaped}
            return

        ioc_id = database.add_or_update_ioc(value, ioc_type)
        tasks, planned_sources = _build_enrich_tasks(value, ioc_type, ioc_id)
        yield {
            'event': 'meta',
            'ioc': value,
            'type': ioc_type,
            'allowlisted': False,
            'pending': len(tasks),
        }

        results: dict[str, Any] = {}
        scores: list[tuple[str, int]] = []
        unavailable: list[Unavailable] = []
        # Wrap each task so the source's display name survives a soft-fail
        # (``_run_source`` returns ``None`` when an API key is missing or
        # the upstream has no data). Without the wrapper, ``as_completed``
        # surfaces a bare ``None`` and the dashboard counter stalls at
        # "landed/total" because skipped sources never emit a frame.
        async def _named(name: str, awaitable: Any) -> tuple[str, Any]:
            try:
                return name, await awaitable
            except BaseException:
                return name, None

        # ``asyncio.as_completed`` returns futures in completion order so
        # the fastest source surfaces first.
        futures = [asyncio.ensure_future(_named(n, c)) for n, c in tasks]
        try:
            for fut in asyncio.as_completed(futures):
                name, item = await fut
                if isinstance(item, Unavailable):
                    # Never answered — same ``skipped`` frame (so the
                    # landed/total counter keeps working) plus the reason.
                    unavailable.append(item)
                    yield {'event': 'skipped', 'name': name, 'reason': item.reason}
                    continue
                if item is None:
                    # Soft-fail or crash — emit a ``skipped`` event so the
                    # dashboard counts it toward landed/total instead of
                    # leaving the progress bar hanging. A scarce source
                    # that was not asked says so.
                    if name in held_ledger:
                        yield {'event': 'skipped', 'name': name, 'held': held_ledger[name]}
                    else:
                        yield {'event': 'skipped', 'name': name}
                    continue
                display_name, data, src_score, contributes = item
                entry = {'score': src_score, 'data': data}
                results[display_name] = entry
                if contributes:
                    scores.append((display_name, src_score))
                yield {'event': 'module', 'name': display_name, 'entry': entry}
        finally:
            # Cancel any straggler if the consumer disconnected mid-stream.
            for f in futures:
                if not f.done():
                    f.cancel()

        shaped = _finalize_enrich(
            value, ioc_type, ioc_id, results, scores, planned_sources,
            unavailable=unavailable, defer_score=ioc_type == 'url',
        )
        if ioc_type == 'email':
            shaped = await _with_email_domain(shaped, ioc_id)
        elif ioc_type == 'url':
            shaped = await _with_url_host(shaped, ioc_id)
        yield {'event': 'final', 'result': shaped}
    finally:
        http.rate_limited_ctx.reset(ledger_token)
        http.failures_ctx.reset(failures_token)
        ratelimit.priority_ctx.reset(priority_token)
        held_ctx.reset(held_token)
        if deep_token is not None:
            deep_ctx.reset(deep_token)
        if no_cache_token is not None:
            no_cache_ctx.reset(no_cache_token)


def enrich_ioc(
    value: str, ioc_type: str, *, no_cache: bool = False, wait: float | None = None, deep: bool = False,
    only: Any = None,
) -> dict:
    """Sync wrapper: drives :func:`enrich_ioc_async` via :func:`asyncio.run`.

    Existing call sites (``cli.handle_enrich``, ``cli.handle_show``) stay
    unchanged — only the internals are now parallel. The optional
    ``no_cache`` flag forces every source to refetch rather than reading
    from the SQLite cache, matching the ``--no-cache`` CLI flag; ``wait``
    matches ``--wait``.
    """
    return asyncio.run(enrich_ioc_async(value, ioc_type, no_cache=no_cache, wait=wait, deep=deep, only=only))


def spend_order(iocs: list[tuple[str, str]]) -> list[int]:
    """Indexes of ``iocs`` in the order a batch should start them.

    Stable: indicators of equal priority keep their input order.
    """
    return sorted(range(len(iocs)), key=lambda i: spend_priority(iocs[i][1]))


async def enrich_many_async(
    iocs: list[tuple[str, str]],
    *,
    no_cache: bool = False,
    wait: float | None = None,
    deep: bool = False,
    on_progress: Callable[[int, int, dict | None], None] | None = None,
    only: Any = None,
) -> list[dict]:
    """Enrich a batch of (value, ioc_type) pairs in parallel.

    One ``enrich_ioc_async`` coroutine per IOC; a crashing IOC can't take
    down the batch — failed entries are dropped silently (matching the
    per-source never-crash contract one level up). The returned list is in
    input order, minus any crashes.

    **Spend order.** The batch is *started* in :func:`spend_order`: hashes
    and URLs, then IPs, e-mail, bare domains. Scarce sources hand out their
    few immediate tokens in that order, and the rate limiter keeps to it
    for everything that has to queue. So when a batch is larger than
    VirusTotal's 4 a minute, the indicators that come back ``degraded``
    are the ones that needed it least.

    **Wait mode.** With ``wait`` (seconds a request may queue), the batch
    runs a few indicators at a time and each one finishes complete; total
    time is then set by the scarcest source, about a minute per four
    VirusTotal lookups. Without it everything fans out at once and a
    request gives up on an empty bucket after 30 s.

    ``on_progress(done, total, result)`` is called as each indicator
    finishes (``result`` is ``None`` for one that crashed).
    """
    total = len(iocs)
    slots: list[dict | None] = [None] * total
    patient = bool(wait and wait > 0)
    gate = asyncio.Semaphore(_WAIT_CONCURRENCY) if patient else None
    done = 0
    # Only the options that are set, so a plain batch calls
    # ``enrich_ioc_async(value, ioc_type)`` exactly as it always did.
    options: dict[str, Any] = {}
    if no_cache:
        options['no_cache'] = True
    if patient:
        options['wait'] = wait
    if deep:
        options['deep'] = True
    if only:
        named, unknown = resolve_only(only)
        if unknown or not named:        # before any work starts, not once per indicator
            raise ValueError(
                f"unknown source(s): {', '.join(unknown) or '(none given)'}; known: {', '.join(SOURCE_NAMES)}"
            )
        options['only'] = named
    # Scarce requests reach the limiter in spend order (see _SpendTurns).
    turns = _SpendTurns([spend_priority(ioc_type) for _, ioc_type in iocs])

    async def one(index: int) -> None:
        nonlocal done
        value, ioc_type = iocs[index]
        result: dict | None = None
        turn = turns.turn(spend_priority(ioc_type))
        turn_token = turn_ctx.set(turn)
        try:
            if gate is not None:
                async with gate:
                    result = await enrich_ioc_async(value, ioc_type, **options)
            else:
                result = await enrich_ioc_async(value, ioc_type, **options)
        except Exception:
            result = None
        finally:
            # Whatever happened, this indicator no longer holds up the
            # ranks below it.
            turn.release()
            turn_ctx.reset(turn_token)
        slots[index] = result
        done += 1
        if on_progress is not None:
            with contextlib.suppress(Exception):
                on_progress(done, total, result)

    # Tasks start in the order they are created. In wait mode the semaphore
    # admits them first-come, so creation order is spend order. A plain batch
    # has no such gate: give each priority group a short head start.
    running: list[asyncio.Task[None]] = []
    previous: int | None = None
    for index in spend_order(iocs):
        priority = spend_priority(iocs[index][1])
        if gate is None and previous is not None and priority != previous:
            await asyncio.sleep(_SPEND_STAGGER_S)
        previous = priority
        running.append(asyncio.ensure_future(one(index)))
    if running:
        await asyncio.gather(*running)
    return [item for item in slots if item is not None]


def enrich_many(
    iocs: list[tuple[str, str]],
    *,
    no_cache: bool = False,
    wait: float | None = None,
    deep: bool = False,
    on_progress: Callable[[int, int, dict | None], None] | None = None,
    only: Any = None,
) -> list[dict]:
    """Sync wrapper for :func:`enrich_many_async` — used by the bulk CLI path."""
    return asyncio.run(enrich_many_async(
        iocs, no_cache=no_cache, wait=wait, deep=deep, on_progress=on_progress, only=only,
    ))
