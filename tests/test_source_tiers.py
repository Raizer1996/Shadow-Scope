"""Source tiers (2026-12 usage review).

Tier 0 is local (cache, own blocklist, downloaded lists), tier 1 the generous
APIs, tier 2 the scarce ones: VirusTotal (4 a minute, 500 a day) and Censys
(250 a month). The scarce ones used to be asked for every indicator. Now they
are asked only when the answer can still matter, and a result says which
ones were left out.
"""

from __future__ import annotations

import asyncio
import threading
import time

import pytest

from ioc_tool.core import enrich, ratelimit, report
from ioc_tool.ui import cli
from ioc_tool.web import api

IP = "203.0.113.77"
DOMAIN = "quiet-corner.example"
HASH = "a" * 64
URL = "http://bad.example/payload.exe"


@pytest.fixture
def db(monkeypatch, tmp_path):
    from ioc_tool.core import database as _db

    monkeypatch.setattr(_db, "DB_PATH", str(tmp_path / "ioc.db"))
    _db.init_db()
    for name in ("ALLOWLIST_DOMAINS", "ALLOWLIST_CIDRS", "WATCHLIST_DOMAINS", "SPEND_POLICY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("WATCHLIST_BUILTIN", "0")
    monkeypatch.setenv("URL_HOST_FLOOR", "0")
    monkeypatch.setenv("SHADOWSCOPE_FAILOVER_DISABLE", "1")
    return _db


class _Sources:
    """Stands in for every remote source: answers by source key, records who was asked."""

    def __init__(self) -> None:
        self.answers: dict[str, object] = {}
        self.delays: dict[str, float] = {}
        self.calls: list[tuple[str, int]] = []
        self._lock = threading.Lock()

    def asked(self, key: str) -> int:
        return sum(1 for name, _ in self.calls if name == key)

    def run(self, ioc_id, source_key, display_name, fetcher, scorer, **options):
        with self._lock:
            self.calls.append((source_key, ioc_id))
        if source_key in self.delays:
            time.sleep(self.delays[source_key])
        answer = self.answers.get(source_key)
        if callable(answer):
            answer = answer(ioc_id)
        if isinstance(answer, Exception):
            raise answer
        if answer is None or isinstance(answer, enrich.Unavailable):
            return answer
        return (display_name, {}, int(answer), not options.get("info_only", False))


@pytest.fixture
def sources(monkeypatch, db):
    fake = _Sources()
    monkeypatch.setattr(enrich, "_run_source", fake.run)
    monkeypatch.setattr(enrich, "_tor_check", lambda value: None)
    return fake


# --------------------------------------------------------- the scarce judge


def test_virustotal_is_not_asked_once_the_free_sources_say_critical(sources, db):
    sources.answers = {"feodo": 100}
    result = enrich.enrich_ioc(IP, "ip")
    assert sources.asked("virustotal") == 0
    assert result["risk_tier"] == "Critical" and "VirusTotal" not in result["modules"]
    assert "Critical" in result["held"]["VirusTotal"]
    # Left out on purpose is not a failure: complete, and the score is recorded.
    assert result["degraded"] is False and result["unavailable"] == {}
    ioc_id = db.get_ioc_id(IP)
    row = db.get_db_connection().execute("SELECT last_score FROM iocs WHERE id = ?", (ioc_id,)).fetchone()
    assert row["last_score"] == result["final_score"]


def test_virustotal_is_asked_when_the_free_sources_leave_it_open(sources):
    result = enrich.enrich_ioc(IP, "ip")                       # nobody knows it
    assert sources.asked("virustotal") == 1 and "VirusTotal" not in result["held"]

    sources.calls.clear()
    sources.answers = {"abuseipdb": 60}                        # Medium: could still be worse
    result = enrich.enrich_ioc("203.0.113.78", "ip")
    assert result["risk_tier"] == "Medium"
    assert sources.asked("virustotal") == 1 and result["held"] == {}


def test_virustotal_answer_still_counts(sources):
    sources.answers = {"virustotal": 100}
    result = enrich.enrich_ioc(HASH, "hash")
    assert result["modules"]["VirusTotal"]["score"] == 100 and result["risk_tier"] == "Critical"


def test_own_blocklist_settles_it_without_any_lookup(sources, monkeypatch):
    monkeypatch.setattr(enrich.userlists, "block_hit", lambda value, kind: {"pattern": value, "note": ""})
    result = enrich.enrich_ioc(DOMAIN, "domain")
    assert sources.asked("virustotal") == 0 and "VirusTotal" in result["held"]


@pytest.mark.parametrize("kind,value", [("cve", "CVE-2024-3400"), ("asn", "AS64500")])
def test_types_virustotal_does_not_cover_are_untouched(sources, kind, value):
    result = enrich.enrich_ioc(value, kind)
    assert result["held"] == {}


# ------------------------------------------------------- the scarce context


def test_censys_is_asked_only_for_an_ip_worth_investigating(sources):
    result = enrich.enrich_ioc(IP, "ip")                       # score 0
    assert sources.asked("censys") == 0
    assert "below Medium" in result["held"]["Censys"]

    sources.calls.clear()
    sources.answers = {"abuseipdb": 60}
    result = enrich.enrich_ioc("203.0.113.78", "ip")
    assert sources.asked("censys") == 1 and "Censys" not in result["held"]


def test_censys_waits_for_what_virustotal_says(sources):
    # The free sources know nothing; VirusTotal lifts it to Medium.
    sources.answers = {"virustotal": 60}
    sources.delays = {"virustotal": 0.15}
    result = enrich.enrich_ioc(IP, "ip")
    assert result["risk_tier"] == "Medium"
    assert sources.asked("censys") == 1 and result["held"] == {}


# ------------------------------------------------------------ the overrides


def test_deep_asks_everything(sources):
    sources.answers = {"feodo": 100}
    result = enrich.enrich_ioc(IP, "ip", deep=True)
    assert sources.asked("virustotal") == 1 and sources.asked("censys") == 1
    assert result["held"] == {}

    sources.calls.clear()
    sources.answers = {}
    result = enrich.enrich_ioc("203.0.113.78", "ip", deep=True)   # score 0: Censys anyway
    assert sources.asked("censys") == 1 and result["held"] == {}


def test_spend_policy_full_restores_the_old_behaviour(sources, monkeypatch):
    monkeypatch.setenv("SPEND_POLICY", "full")
    assert enrich.spend_policy() == "full"
    sources.answers = {"feodo": 100}
    result = enrich.enrich_ioc(IP, "ip")
    assert sources.asked("virustotal") == 1 and sources.asked("censys") == 1 and result["held"] == {}


@pytest.mark.parametrize("raw,expected", [("", "staged"), ("staged", "staged"), ("FULL", "full"), ("nonsense", "staged")])
def test_spend_policy_parsing(monkeypatch, raw, expected):
    monkeypatch.setenv("SPEND_POLICY", raw)
    assert enrich.spend_policy() == expected


# ------------------------------------------------------- the cache is tier 0


def test_a_cached_answer_is_used_whatever_the_tier(db, monkeypatch):
    ioc_id = db.add_or_update_ioc(IP, "ip")
    db.add_enrichment(ioc_id, "virustotal", {"cached": True}, 70)
    db.add_enrichment(ioc_id, "censys", {"cached": True}, 0)
    monkeypatch.setattr(enrich, "_tor_check", lambda value: None)
    fetched: list[str] = []
    real = enrich._run_source

    def spy(ioc_id, source_key, display_name, fetcher, scorer, **options):
        # Everything but the two scarce sources answers "no hit" without a request.
        if source_key not in ("virustotal", "censys"):
            return ("Feodo", {}, 100, True) if source_key == "feodo" else None
        return real(ioc_id, source_key, display_name, lambda: fetched.append(source_key), scorer, **options)

    monkeypatch.setattr(enrich, "_run_source", spy)
    result = enrich.enrich_ioc(IP, "ip")
    assert fetched == []                                       # nothing went out
    assert result["modules"]["VirusTotal"]["score"] == 70 and "Censys" in result["modules"]
    assert result["held"] == {}


def test_no_cache_does_not_turn_a_stale_answer_into_a_reason_to_ask(sources, db):
    ioc_id = db.add_or_update_ioc(IP, "ip")
    db.add_enrichment(ioc_id, "virustotal", {"cached": True}, 70)
    sources.answers = {"feodo": 100}
    result = enrich.enrich_ioc(IP, "ip", no_cache=True)
    assert sources.asked("virustotal") == 0 and "VirusTotal" in result["held"]


# ----------------------------------------------------- nothing can get stuck


def test_a_slow_free_source_does_not_hold_virustotal_back_for_long(sources, monkeypatch):
    monkeypatch.setattr(enrich, "_JUDGE_GRACE_S", 0.05)
    sources.answers = {"feodo": 100}
    sources.delays = {"feodo": 0.4}
    started = time.monotonic()
    result = enrich.enrich_ioc(IP, "ip")
    assert time.monotonic() - started < 5
    assert sources.asked("virustotal") == 1                    # asked before Feodo answered
    assert result["risk_tier"] == "Critical" and "VirusTotal" not in result["held"]


def test_a_crashing_free_source_releases_the_scarce_ones(sources):
    sources.answers = {"abuseipdb": RuntimeError("boom"), "greynoise": enrich.Unavailable("GreyNoise", "timeout", True)}
    result = enrich.enrich_ioc(IP, "ip")
    assert sources.asked("virustotal") == 1
    assert result["degraded"] is True and "GreyNoise" in result["unavailable"]


# ------------------------------------------------- what the result remembers


def test_what_was_left_out_is_stored_and_cleared(sources, db):
    sources.answers = {"feodo": 100}
    enrich.enrich_ioc(IP, "ip")
    ioc_id = db.get_ioc_id(IP)
    assert set(db.get_last_held(ioc_id)) == {"VirusTotal"}
    enrich.enrich_ioc(IP, "ip", deep=True)
    assert db.get_last_held(ioc_id) == {}
    assert db.get_last_held(None) == {} and db.get_last_held(999999) == {}


def test_a_url_carries_what_was_left_out_for_it_and_its_host(sources, db, monkeypatch):
    monkeypatch.delenv("URL_HOST_FLOOR", raising=False)        # the host gets its own lookup
    # URLhaus knows the URL itself; nobody knows the host.
    sources.answers = {"urlhaus": lambda ioc_id: 100 if ioc_id == db.get_ioc_id(URL) else None}
    result = enrich.enrich_ioc(URL, "url")
    url_id = db.get_ioc_id(URL)
    assert url_id is not None
    asked_for = [ioc_id for key, ioc_id in sources.calls if key == "virustotal"]
    assert asked_for and url_id not in asked_for               # the host only
    assert "VirusTotal" in result["held"]
    assert db.get_last_held(url_id) == result["held"]


def test_the_stream_says_which_source_was_left_out(sources):
    sources.answers = {"feodo": 100}

    async def collect():
        return [event async for event in enrich.enrich_ioc_stream(IP, "ip")]

    events = asyncio.run(collect())
    skipped = {e["name"]: e for e in events if e["event"] == "skipped"}
    assert "Critical" in skipped["VirusTotal"]["held"]
    assert "held" not in skipped["AbuseIPDB"]                  # asked, had nothing
    final = events[-1]["result"]
    assert set(final["held"]) == {"VirusTotal"}

    sources.calls.clear()

    async def collect_deep():
        return [event async for event in enrich.enrich_ioc_stream("203.0.113.78", "ip", deep=True)]

    assert asyncio.run(collect_deep())[-1]["result"]["held"] == {}
    assert sources.asked("virustotal") == 1


# --------------------------------------------- spend order survives the gate


def test_turns_let_the_higher_rank_go_first():
    async def scenario() -> list[str]:
        turns = enrich._SpendTurns([0, 3])
        first, last = turns.turn(0), turns.turn(3)
        order: list[str] = []

        async def low() -> None:
            await last.wait()
            order.append("domain")

        task = asyncio.ensure_future(low())
        await asyncio.sleep(0.02)
        assert order == []                                     # still the hash's turn
        await first.wait()                                     # the top rank never waits
        order.append("hash")
        first.release()
        first.release()                                        # twice does no harm
        await asyncio.wait_for(task, 2)
        return order

    assert asyncio.run(scenario()) == ["hash", "domain"]


def test_the_one_token_goes_to_the_hash_even_when_the_domain_is_ready_first(sources, monkeypatch):
    monkeypatch.delenv("RATELIMIT_VIRUSTOTAL_DISABLE", raising=False)
    monkeypatch.setenv("RATELIMIT_VIRUSTOTAL", "1/600")
    ratelimit.reset()
    try:
        sources.delays = {"malwarebazaar": 0.3}                # the hash's free sources are slow
        sources.answers = {
            "virustotal": lambda ioc_id: 50 if ratelimit.acquire("virustotal", timeout=0) else
            enrich.Unavailable("VirusTotal", "rate_limited", True),
        }
        results = asyncio.run(asyncio.wait_for(
            enrich.enrich_many_async([(DOMAIN, "domain"), (HASH, "hash")]), 20,
        ))
    finally:
        ratelimit.reset()
    by_type = {r["type"]: r for r in results}
    assert "VirusTotal" in by_type["hash"]["modules"]
    assert by_type["domain"]["unavailable"].get("VirusTotal") == "rate_limited"


def test_a_crashed_indicator_does_not_block_the_ranks_below(sources, monkeypatch):
    original = enrich.parser.normalize_value

    def normalize(value, kind):
        if value == HASH:
            raise RuntimeError("boom")
        return original(value, kind)

    monkeypatch.setattr(enrich.parser, "normalize_value", normalize)
    results = asyncio.run(asyncio.wait_for(
        enrich.enrich_many_async([(DOMAIN, "domain"), (HASH, "hash")]), 20,
    ))
    assert [r["ioc"] for r in results] == [DOMAIN] and sources.asked("virustotal") == 1


# ------------------------------------------------------------------ surfaces


def test_cli_deep_flag_and_note(monkeypatch, capsys):
    parse = cli.build_parser().parse_args
    assert parse(["enrich", "8.8.8.8"]).deep is False
    assert parse(["enrich", "8.8.8.8", "--deep"]).deep is True
    assert parse(["--deep", "enrich", "8.8.8.8"]).deep is True

    seen: list[dict] = []

    def fake_many(iocs, **options):
        seen.append(options)
        return [{"ioc": value, "type": kind, "modules": {}, "final_score": 0, "degraded": False,
                 "unavailable": {}, "held": {} if options.get("deep") else {"Censys": "score 0 is below Medium"}}
                for value, kind in iocs]

    monkeypatch.setattr(cli.enrich, "enrich_many", fake_many)
    cli.handle_enrich(parse(["enrich", "--text", "203.0.113.5 203.0.113.6"]))
    out = capsys.readouterr().out
    assert "Censys for 2 indicators" in out and "--deep" in out
    cli.handle_enrich(parse(["enrich", "--text", "203.0.113.5 203.0.113.6", "--deep"]))
    assert "Not asked" not in capsys.readouterr().out
    assert "deep" not in seen[0] and seen[1]["deep"] is True


def test_cli_note_for_one_indicator_gives_the_reason():
    one = [{"held": {"VirusTotal": "already Critical (100) on the free sources"}}]
    assert "VirusTotal (already Critical (100) on the free sources)" in (cli._held_note(one) or "")
    assert cli._held_note([{"held": {}}]) is None and cli._held_note([{}, {}]) is None


def test_dashboard_shape_and_cached_view(sources, db):
    sources.answers = {"feodo": 100}
    result = enrich.enrich_ioc(IP, "ip")
    assert set(api._to_ui_shape(result, None)["held"]) == {"VirusTotal"}
    rebuilt = {k: v for k, v in result.items() if k not in ("held", "degraded", "unavailable")}
    assert set(api._to_ui_shape(rebuilt, None)["held"]) == {"VirusTotal"}     # from the stored row


def test_report_says_what_was_not_asked(sources, db):
    sources.answers = {"feodo": 100}
    enrich.enrich_ioc(IP, "ip")
    title, blocks = report.ioc_report(db.get_ioc_id(IP), IP, "ip")
    text = report.to_markdown(blocks)
    assert "Not asked on the latest run" in text and "VirusTotal" in text


def test_mcp_tools_take_deep_and_show_what_was_left_out(sources, db, monkeypatch):
    pytest.importorskip("mcp", reason="MCP extra not installed")  # optional dependency
    from ioc_tool import mcp_server

    sources.answers = {"feodo": 100}
    result = asyncio.run(mcp_server.enrich_ioc(IP))
    assert set(result["held"]) == {"VirusTotal"}
    assert set(mcp_server.show_cached(IP)["held"]) == {"VirusTotal"}
    result = asyncio.run(mcp_server.enrich_ioc(IP, deep=True))
    assert result["held"] == {} and sources.asked("virustotal") == 1
    many = asyncio.run(mcp_server.enrich_many(["203.0.113.80"], deep=True))
    assert many["results"][0]["held"] == {}
