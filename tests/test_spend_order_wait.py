"""Spend order and ``--wait`` (2026-12 usage review).

VirusTotal's free tier is 4 lookups a minute. A 12-indicator batch gave them
to whichever came first; the payload URL and the file hash came back
``rate_limited``. And nothing let a batch finish complete instead of fast.
"""

from __future__ import annotations

import asyncio
import threading
import time

import pytest

from ioc_tool.core import enrich, http, ratelimit
from ioc_tool.ui import cli


@pytest.fixture(autouse=True)
def _fresh_limiter(monkeypatch):
    # The suite switches every bucket off (tests/conftest.py); these tests are
    # about the VirusTotal bucket, so switch that one back on.
    monkeypatch.delenv("RATELIMIT_VIRUSTOTAL_DISABLE", raising=False)
    ratelimit.reset()
    monkeypatch.setattr(enrich, "_SPEND_STAGGER_S", 0.0)
    yield
    ratelimit.reset()


# ------------------------------------------------------- the limiter's queue


def _drain(bucket: ratelimit.Bucket) -> None:
    while bucket.acquire(timeout=0):
        pass


def _queue(bucket: ratelimit.Bucket, priorities: list[int], timeout: float = 5.0) -> list[int]:
    """Start one waiter per priority, in the given order; return the order served."""
    served: list[int] = []
    lock = threading.Lock()

    def waiter(priority: int) -> None:
        if bucket.acquire(timeout=timeout, priority=priority):
            with lock:
                served.append(priority)

    threads = []
    for priority in priorities:
        thread = threading.Thread(target=waiter, args=(priority,))
        thread.start()
        threads.append(thread)
        # Let it reach the queue before the next arrives.
        deadline = time.monotonic() + 2
        while len(bucket._waiters) < len(threads) and time.monotonic() < deadline:
            time.sleep(0.001)
    for thread in threads:
        thread.join(timeout=10)
    return served


def test_waiters_are_served_by_priority_not_arrival():
    bucket = ratelimit.Bucket(capacity=1, refill_per_sec=0.0001)
    _drain(bucket)
    priorities = [3, 1, 0, 2, 1]
    served: list[int] = []

    def release() -> None:
        # Hand out one token at a time once everybody is queued.
        for _ in priorities:
            with bucket._cond:
                bucket.tokens = 1.0
                bucket._cond.notify_all()
            deadline = time.monotonic() + 2
            while bucket.tokens >= 1.0 and time.monotonic() < deadline:
                time.sleep(0.001)

    lock = threading.Lock()

    def waiter(priority: int) -> None:
        if bucket.acquire(timeout=10, priority=priority):
            with lock:
                served.append(priority)

    threads = []
    for priority in priorities:
        thread = threading.Thread(target=waiter, args=(priority,))
        thread.start()
        threads.append(thread)
        deadline = time.monotonic() + 2
        while len(bucket._waiters) < len(threads) and time.monotonic() < deadline:
            time.sleep(0.001)
    release()
    for thread in threads:
        thread.join(timeout=10)
    assert served == [0, 1, 1, 2, 3]
    assert bucket._waiters == []


def test_equal_priorities_are_first_come_first_served():
    bucket = ratelimit.Bucket(capacity=1, refill_per_sec=200)
    _drain(bucket)
    order: list[str] = []
    lock = threading.Lock()

    def waiter(name: str) -> None:
        if bucket.acquire(timeout=5, priority=1):
            with lock:
                order.append(name)

    threads = []
    for name in "abcd":
        thread = threading.Thread(target=waiter, args=(name,))
        thread.start()
        threads.append(thread)
        time.sleep(0.02)   # arrivals well apart; refill is one token per 5 ms
    for thread in threads:
        thread.join(timeout=10)
    assert order == list("abcd")


def test_a_waiter_that_gives_up_does_not_block_the_queue():
    bucket = ratelimit.Bucket(capacity=1, refill_per_sec=20)   # one token per 50 ms
    _drain(bucket)
    results: dict[str, bool] = {}

    def impatient() -> None:
        results["impatient"] = bucket.acquire(timeout=0.005, priority=0)

    def patient() -> None:
        results["patient"] = bucket.acquire(timeout=5, priority=5)

    first = threading.Thread(target=impatient)
    second = threading.Thread(target=patient)
    first.start()
    second.start()
    first.join(timeout=5)
    second.join(timeout=5)
    assert results == {"impatient": False, "patient": True}
    assert bucket._waiters == []


def test_no_contention_means_no_waiting():
    bucket = ratelimit.Bucket(capacity=3, refill_per_sec=0.0001)
    started = time.monotonic()
    assert [bucket.acquire(timeout=0, priority=p) for p in (9, 0, 4)] == [True, True, True]
    assert bucket.acquire(timeout=0) is False
    assert time.monotonic() - started < 0.5


def test_acquire_reads_the_priority_of_the_current_run(monkeypatch):
    seen: list[int] = []
    bucket = ratelimit.get_bucket("virustotal")
    assert bucket is not None
    monkeypatch.setattr(bucket, "acquire", lambda timeout=30.0, priority=0: seen.append(priority) or True)
    ratelimit.acquire("virustotal")
    token = ratelimit.priority_ctx.set(3)
    try:
        ratelimit.acquire("virustotal")
        ratelimit.acquire("virustotal", priority=1)
    finally:
        ratelimit.priority_ctx.reset(token)
    assert seen == [0, 3, 1]
    assert ratelimit.acquire("no-such-source", priority=7) is True


def test_refill_interval():
    assert ratelimit.refill_interval("virustotal") == pytest.approx(15.0)
    assert ratelimit.refill_interval("no-such-source") is None


# ---------------------------------------------------------------- the order


BATCH = [
    ("quiet.example", "domain"),
    ("203.0.113.5", "ip"),
    ("CVE-2021-44228", "cve"),
    ("a" * 64, "hash"),
    ("billing@harbour.example", "email"),
    ("https://harbour.example/a.exe", "url"),
    ("other.example", "domain"),
    ("b" * 32, "hash"),
]


def test_spend_order_hashes_and_urls_then_ips_then_domains():
    order = [BATCH[i][1] for i in enrich.spend_order(BATCH)]
    assert order == ["hash", "url", "hash", "ip", "email", "domain", "domain", "cve"]
    assert enrich.spend_order([]) == []
    assert enrich.spend_priority("hash") < enrich.spend_priority("ip") < enrich.spend_priority("domain")
    assert enrich.spend_priority("something-new") > enrich.spend_priority("domain")


def test_batch_starts_in_spend_order_and_returns_in_input_order(monkeypatch):
    started: list[str] = []

    async def fake(value, ioc_type):          # no options: a plain batch calls it bare
        started.append(ioc_type)
        await asyncio.sleep(0)
        return {"ioc": value, "type": ioc_type}

    monkeypatch.setattr(enrich, "enrich_ioc_async", fake)
    results = enrich.enrich_many(BATCH)
    assert started == ["hash", "url", "hash", "ip", "email", "domain", "domain", "cve"]
    assert [r["ioc"] for r in results] == [value for value, _ in BATCH]


def test_a_crashing_indicator_is_dropped_and_the_rest_keep_their_order(monkeypatch):
    async def fake(value, ioc_type):
        if ioc_type == "ip":
            raise RuntimeError("boom")
        return {"ioc": value}

    monkeypatch.setattr(enrich, "enrich_ioc_async", fake)
    seen: list[tuple[int, int, bool]] = []
    results = enrich.enrich_many(BATCH, on_progress=lambda done, total, result: seen.append((done, total, result is None)))
    assert [r["ioc"] for r in results] == [value for value, kind in BATCH if kind != "ip"]
    assert [done for done, _, _ in seen] == list(range(1, len(BATCH) + 1))
    assert sum(1 for _, _, crashed in seen if crashed) == 1 and {total for _, total, _ in seen} == {len(BATCH)}
    assert enrich.enrich_many([]) == []


def test_options_are_passed_only_when_set(monkeypatch):
    calls: list[dict] = []

    async def fake(value, ioc_type, **options):
        calls.append(options)
        return {"ioc": value}

    monkeypatch.setattr(enrich, "enrich_ioc_async", fake)
    enrich.enrich_many(BATCH[:2])
    enrich.enrich_many(BATCH[:2], no_cache=True)
    enrich.enrich_many(BATCH[:2], wait=120)
    enrich.enrich_many(BATCH[:2], wait=0)
    assert calls == [{}, {}, {"no_cache": True}, {"no_cache": True}, {"wait": 120}, {"wait": 120}, {}, {}]


def test_wait_mode_runs_a_few_at_a_time_in_spend_order(monkeypatch):
    running = 0
    peak = 0
    started: list[str] = []

    async def fake(value, ioc_type, **options):
        nonlocal running, peak
        assert options == {"wait": 30}
        running += 1
        peak = max(peak, running)
        started.append(ioc_type)
        await asyncio.sleep(0.01)
        running -= 1
        return {"ioc": value}

    monkeypatch.setattr(enrich, "enrich_ioc_async", fake)
    batch = BATCH + [(f"host{i}.example", "domain") for i in range(8)]
    results = enrich.enrich_many(batch, wait=30)
    assert peak == enrich._WAIT_CONCURRENCY == 4
    assert started[:5] == ["hash", "url", "hash", "ip", "email"]
    assert [r["ioc"] for r in results] == [value for value, _ in batch]


# --------------------------------------------- through the real orchestrator


@pytest.fixture
def db(monkeypatch, tmp_path):
    from ioc_tool.core import database as _db

    monkeypatch.setattr(_db, "DB_PATH", str(tmp_path / "ioc.db"))
    _db.init_db()
    for name in ("ALLOWLIST_DOMAINS", "ALLOWLIST_CIDRS", "WATCHLIST_DOMAINS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("URL_HOST_FLOOR", "0")
    # Keep the picture to one source: no OTX stand-in for a throttled VirusTotal.
    monkeypatch.setenv("SHADOWSCOPE_FAILOVER_DISABLE", "1")
    return _db


class _Response:
    status_code = 200
    headers: dict[str, str] = {}

    def json(self):
        return {"ok": True}


def _one_scarce_source(monkeypatch, seen=None):
    """Every indicator has one source: a call through the ``virustotal`` bucket."""
    monkeypatch.setattr(http.requests, "request", lambda method, url, timeout=None, **kw: _Response())

    def build(value, ioc_type, ioc_id):
        def fetch():
            if seen is not None:
                seen.append((ioc_type, ratelimit.priority_ctx.get(), http.patience_ctx.get()))
            response = http.get("virustotal", f"https://vt.invalid/{ioc_type}")
            return response.json() if response is not None else None

        task = asyncio.to_thread(enrich._run_source, ioc_id, "virustotal", "VirusTotal", fetch, lambda data: 0)
        return [("VirusTotal", task)], {"virustotal"}

    monkeypatch.setattr(enrich, "_build_enrich_tasks", build)


def test_scarce_tokens_go_to_the_hash_and_the_url(db, monkeypatch):
    monkeypatch.setenv("RATELIMIT_VIRUSTOTAL", "2/3600")       # two tokens, no refill to speak of
    monkeypatch.setattr(http, "_DEFAULT_RATE_TIMEOUT_S", 0.3)
    monkeypatch.setattr(enrich, "_SPEND_STAGGER_S", 0.05)
    _one_scarce_source(monkeypatch)
    batch = [("quiet.example", "domain"), ("203.0.113.5", "ip"), ("other.example", "domain"),
             ("a" * 64, "hash"), ("https://harbour.example/a.exe", "url")]
    results = enrich.enrich_many(batch)
    answered = {r["type"]: "VirusTotal" in r["modules"] for r in results if r["type"] in ("hash", "url", "ip")}
    assert answered == {"hash": True, "url": True, "ip": False}
    limited = [r["type"] for r in results if (r.get("unavailable") or {}).get("VirusTotal") == "rate_limited"]
    assert sorted(limited) == ["domain", "domain", "ip"]
    assert [r["ioc"] for r in results] == [value for value, _ in batch]          # input order kept


def test_wait_mode_finishes_complete(db, monkeypatch):
    monkeypatch.setenv("RATELIMIT_VIRUSTOTAL", "2/0.2")        # two tokens, one more every 100 ms
    monkeypatch.setattr(http, "_DEFAULT_RATE_TIMEOUT_S", 0.01)
    _one_scarce_source(monkeypatch)
    batch = [(f"host{i}.example", "domain") for i in range(6)] + [("a" * 64, "hash")]

    plain = enrich.enrich_many(batch, no_cache=True)
    assert sum(1 for r in plain if r.get("degraded")) >= 3                       # fast and degraded

    time.sleep(0.25)                                                             # let the bucket refill
    seen: list[tuple[int, int]] = []
    patient = enrich.enrich_many(batch, no_cache=True, wait=10, on_progress=lambda d, t, r: seen.append((d, t)))
    assert [r.get("degraded", False) for r in patient] == [False] * len(batch)   # slow and complete
    assert all("VirusTotal" in r["modules"] for r in patient)
    assert seen == [(i, len(batch)) for i in range(1, len(batch) + 1)]


def test_a_run_carries_its_priority_and_patience_into_the_worker_thread(db, monkeypatch):
    seen: list[tuple[str, int, float | None]] = []
    _one_scarce_source(monkeypatch, seen)
    enrich.enrich_ioc("a" * 64, "hash")
    enrich.enrich_ioc("quiet.example", "domain", wait=45)
    assert seen == [("hash", 0, None), ("domain", 3, 45.0)]
    assert ratelimit.priority_ctx.get() == 0 and http.patience_ctx.get() is None  # nothing leaks out


def test_a_urls_host_lookup_inherits_the_urls_priority(db, monkeypatch):
    monkeypatch.setenv("URL_HOST_FLOOR", "1")
    seen: list[tuple[str, int, float | None]] = []
    _one_scarce_source(monkeypatch, seen)
    enrich.enrich_ioc("https://harbour.example/a.exe", "url")
    assert seen == [("url", 0, None), ("domain", 0, None)]


def test_the_stream_path_sets_the_priority_too(db, monkeypatch):
    seen: list[tuple[str, int, float | None]] = []
    _one_scarce_source(monkeypatch, seen)

    async def run():
        return [event async for event in enrich.enrich_ioc_stream("203.0.113.5", "ip")]

    assert asyncio.run(run())[-1]["event"] == "final"
    assert seen == [("ip", 1, None)]


# -------------------------------------------------------------- http helper


def _capture_acquire(monkeypatch):
    timeouts: list[float] = []
    monkeypatch.setattr(ratelimit, "acquire", lambda key, *, timeout=30.0, priority=None: timeouts.append(timeout) or True)
    return timeouts


def test_request_queues_for_as_long_as_the_run_allows(monkeypatch):
    timeouts = _capture_acquire(monkeypatch)
    monkeypatch.setattr(http.requests, "request", lambda method, url, timeout=None, **kw: _Response())
    http.get("virustotal", "https://vt.invalid/x")
    token = http.patience_ctx.set(600.0)
    try:
        http.get("virustotal", "https://vt.invalid/x")
        http.get("virustotal", "https://vt.invalid/x", rate_timeout=2.0)          # explicit still wins
    finally:
        http.patience_ctx.reset(token)
    assert timeouts == [30.0, 600.0, 2.0]


class _TooMany(_Response):
    status_code = 429

    def __init__(self, retry_after: str | None = None):
        self.headers = {"Retry-After": retry_after} if retry_after else {}


@pytest.mark.parametrize(
    ("patience", "retry_after", "slept", "requeue"),
    [
        (None, None, 1.0, http._RETRY_RATE_TIMEOUT_S),    # as before
        (None, "7", 7.0, http._RETRY_RATE_TIMEOUT_S),
        (600.0, None, 15.0, 600.0),                       # one VirusTotal refill interval
        (600.0, "7", 7.0, 600.0),                         # the provider's own number wins
        (4.0, None, 4.0, 4.0),                            # never longer than the run allows
    ],
)
def test_upstream_429_retry(monkeypatch, patience, retry_after, slept, requeue):
    timeouts = _capture_acquire(monkeypatch)
    answers = iter([_TooMany(retry_after), _Response()])
    monkeypatch.setattr(http.requests, "request", lambda method, url, timeout=None, **kw: next(answers))
    naps: list[float] = []
    monkeypatch.setattr(time, "sleep", naps.append)
    token = http.patience_ctx.set(patience)
    try:
        response = http.get("virustotal", "https://vt.invalid/x")
    finally:
        http.patience_ctx.reset(token)
    assert response is not None and response.status_code == 200
    assert naps == [slept] and timeouts[1] == requeue


# ---------------------------------------------------------------------- CLI


def test_wait_flag_parses_before_and_after_the_subcommand():
    parse = cli.build_parser().parse_args
    assert parse(["enrich", "8.8.8.8"]).wait is False
    assert parse(["enrich", "8.8.8.8", "--wait"]).wait is True
    assert parse(["enrich", "--wait", "8.8.8.8"]).wait is True      # does not swallow the indicator
    assert parse(["--wait", "enrich", "8.8.8.8"]).wait is True


def test_cli_passes_wait_to_the_batch_and_reports_progress(monkeypatch, capsys):
    calls: list[dict] = []

    def fake_many(iocs, **options):
        calls.append({k: v for k, v in options.items() if k != "on_progress"})
        if "on_progress" in options:
            options["on_progress"](1, len(iocs), None)
        return [{"ioc": value, "type": kind, "modules": {}, "final_score": 0} for value, kind in iocs]

    monkeypatch.setattr(cli.enrich, "enrich_many", fake_many)
    parse = cli.build_parser().parse_args
    cli.handle_enrich(parse(["enrich", "--text", "203.0.113.5 203.0.113.6", "--json"]))
    cli.handle_enrich(parse(["enrich", "--text", "203.0.113.5 203.0.113.6", "--json", "--wait"]))
    cli.handle_enrich(parse(["enrich", "--text", "203.0.113.5 203.0.113.6", "--wait"]))
    assert calls == [{"no_cache": False}, {"no_cache": False, "wait": 900.0}, {"no_cache": False, "wait": 900.0}]
    capsys.readouterr()


def test_cli_suggests_wait_after_a_rate_limited_run(monkeypatch, capsys):
    def fake_many(iocs, **options):
        return [{"ioc": value, "type": kind, "modules": {}, "final_score": 0, "degraded": True,
                 "unavailable": {"VirusTotal": "rate_limited"}} for value, kind in iocs]

    monkeypatch.setattr(cli.enrich, "enrich_many", fake_many)
    parse = cli.build_parser().parse_args
    cli.handle_enrich(parse(["enrich", "--text", "203.0.113.5 203.0.113.6"]))
    assert "--wait" in capsys.readouterr().out
    cli.handle_enrich(parse(["enrich", "--text", "203.0.113.5 203.0.113.6", "--wait"]))
    assert "add --wait" not in capsys.readouterr().out
