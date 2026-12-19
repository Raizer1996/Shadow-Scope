"""Smoke tests for the MCP server tools (no network: orchestrator is stubbed)."""

from __future__ import annotations

import asyncio

import pytest

pytest.importorskip("mcp")

from ioc_tool import mcp_server  # noqa: E402
from ioc_tool.core import database as _db  # noqa: E402


@pytest.fixture
def _isolated_db(monkeypatch, tmp_path):
    monkeypatch.setattr(_db, "DB_PATH", str(tmp_path / "ioc.db"))
    _db.init_db()


def _stub_enrich(monkeypatch):
    async def fake_async(value, ioc_type, *, no_cache=False):
        big = {"last_analysis_stats": {"malicious": 5, "harmless": 60}, "blob": "x" * 50_000}
        return {
            "ioc": value, "type": ioc_type, "final_score": 65,
            "modules": {"VirusTotal": {"score": 7, "data": big}},
        }

    async def fake_many(iocs, *, no_cache=False):
        return [await fake_async(v, t) for v, t in iocs]

    monkeypatch.setattr(mcp_server.enrich, "enrich_ioc_async", fake_async)
    monkeypatch.setattr(mcp_server.enrich, "enrich_many_async", fake_many)


def test_tools_are_registered():
    names = {t.name for t in asyncio.run(mcp_server.server.list_tools())}
    assert {
        "enrich_ioc", "enrich_many", "extract_and_enrich",
        "show_cached", "list_sources", "cache_stats",
    } <= names


def test_enrich_ioc_refangs_and_adds_tier(monkeypatch):
    _stub_enrich(monkeypatch)
    out = asyncio.run(mcp_server.enrich_ioc("1[.]2[.]3[.]4"))
    assert out["ioc"] == "1.2.3.4"
    assert out["type"] == "ip"
    assert out["risk_tier"] == "High"


def test_enrich_ioc_defang_output(monkeypatch):
    _stub_enrich(monkeypatch)
    out = asyncio.run(mcp_server.enrich_ioc("evil.com", defang_output=True))
    assert out["ioc"] == "evil[.]com"


def test_enrich_ioc_rejects_garbage():
    out = asyncio.run(mcp_server.enrich_ioc("not an ioc at all"))
    assert "error" in out


def test_enrich_many_dedups_and_reports_skipped(monkeypatch):
    _stub_enrich(monkeypatch)
    out = asyncio.run(mcp_server.enrich_many(["8.8.8.8", "8[.]8[.]8[.]8", "???"]))
    assert [r["ioc"] for r in out["results"]] == ["8.8.8.8"]
    assert out["skipped"][0]["ioc"] == "???"


def test_enrich_many_cap():
    out = asyncio.run(mcp_server.enrich_many(["1.1.1.1"] * 51))
    assert "error" in out


def test_extract_and_enrich(monkeypatch):
    _stub_enrich(monkeypatch)
    out = asyncio.run(
        mcp_server.extract_and_enrich("beacon to 203.0.113.9 and hxxp://evil[.]com/x")
    )
    assert "203.0.113.9" in out["extracted"].get("ip", [])
    assert {r["ioc"] for r in out["results"]} >= {"203.0.113.9"}


def test_show_cached_unknown_ioc(_isolated_db):
    out = mcp_server.show_cached("198.51.100.7")
    assert out == {"ioc": "198.51.100.7", "type": "ip", "cached": False}


def test_list_sources_shape(monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    out = mcp_server.list_sources()
    assert out["VirusTotal"]["configured"] is False
    assert out["KEV"]["configured"] is True
    assert "cve" in out["KEV"]["types"]


def test_enrich_ioc_is_compact_by_default(monkeypatch):
    _stub_enrich(monkeypatch)
    out = asyncio.run(mcp_server.enrich_ioc("8.8.8.8"))
    vt = out["modules"]["VirusTotal"]
    assert vt["score"] == 7 and "detail" in vt and "data" not in vt
    assert len(str(out)) < 2_000


def test_enrich_ioc_verbose_returns_raw_data(monkeypatch):
    _stub_enrich(monkeypatch)
    out = asyncio.run(mcp_server.enrich_ioc("8.8.8.8", verbose=True))
    assert "blob" in out["modules"]["VirusTotal"]["data"]


# ---------------------------------------------------------------------------
# Analyst tools — local database only
# ---------------------------------------------------------------------------

@pytest.fixture
def _seeded(_isolated_db, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("analyst tools must not enrich")

    monkeypatch.setattr(mcp_server.enrich, "enrich_ioc_async", boom)
    a = _db.add_or_update_ioc("203.0.113.10", "ip")
    _db.update_last_score(a, 90, 2)
    _db.add_enrichment(a, "threatfox", {"malware": "win.emotet", "first_seen": "2026-06-02 08:00:00 UTC"}, 90)
    _db.add_enrichment(a, "rdns", {"ptr": "mail.evil.example"}, 0)
    b = _db.add_or_update_ioc("203.0.113.77", "ip")
    _db.update_last_score(b, 20, 2)
    return {"a": a, "b": b}


def test_analyst_tools_are_registered():
    names = {t.name for t in asyncio.run(mcp_server.server.list_tools())}
    assert {
        "search_cache", "related_indicators", "ioc_timeline", "report", "record",
        "list_cases", "watchlist", "user_list", "delete_ioc", "triage",
    } <= names
    # One tool records a conclusion; the three it replaced are gone.
    assert not names & {"set_verdict", "add_note", "assign_case"}


def test_search_cache(_seeded):
    out = mcp_server.search_cache("emotet")
    assert [r["ioc"] for r in out["rows"]] == ["203.0.113.10"]
    assert mcp_server.search_cache(types="ip", min_score=50)["total"] == 1
    assert "error" in mcp_server.search_cache(types="banana")
    assert "error" in mcp_server.search_cache(verdict="evil")


def test_tools_refuse_uncached_or_unsupported_input(_seeded):
    for tool in (mcp_server.related_indicators, mcp_server.ioc_timeline):
        assert tool("198.51.100.99")["cached"] is False
        assert "unsupported" in tool("not an ioc")["error"]
    assert mcp_server.record("198.51.100.99", note="x")["cached"] is False


def test_related_timeline_and_report(_seeded):
    groups = {g["key"]: g for g in mcp_server.related_indicators("203[.]0[.]113[.]10")["groups"]}
    assert [i["ioc"] for i in groups["network"]["items"]] == ["203.0.113.77"]
    assert groups["seen_with"]["items"][0] == {
        "ioc": "mail.evil.example", "type": "domain", "score": None, "cached": False, "why": "named by rdns",
    }
    tl = mcp_server.ioc_timeline("203.0.113.10", limit=2)
    assert tl["total"] >= 3 and len(tl["events"]) == 2
    md = mcp_server.report(ioc="203.0.113.10")["markdown"]
    assert md.startswith("# Indicator report: 203[.]0[.]113[.]10") and "Listed on ThreatFox" in md
    assert "error" in mcp_server.report() and "error" in mcp_server.report(ioc="203.0.113.10", case="x")
    assert "error" in mcp_server.report(case="nope")


def test_record_verdict_note_case_roundtrip(_seeded):
    ip = "203.0.113.10"
    out = mcp_server.record(ip, verdict="False Positive", note="our scanner")
    assert out["recorded"] == ["verdict"]
    assert (out["verdict"]["verdict"], out["verdict"]["note"]) == ("false_positive", "our scanner")
    assert out["notes"] == [] and out["case"] is None           # with a verdict the note is its reason

    assert mcp_server.record(ip, verdict="clear")["verdict"] is None
    out = mcp_server.record(ip, note="  blocked on fw ")
    assert out["recorded"] == ["note"] and [n["body"] for n in out["notes"]] == ["blocked on fw"]

    out = mcp_server.record(ip, case="op-nov")
    assert out["recorded"] == ["case"] and out["case"] == "op-nov"
    cases = mcp_server.list_cases()["cases"]
    assert cases == [{
        "case": "op-nov", "status": "open", "description": None, "max_score": 90,
        "indicators": [{"ioc": ip, "type": "ip", "score": 90}],
    }]
    assert "# Case report: op-nov" in mcp_server.report(case="op-nov")["markdown"]
    out = mcp_server.record(ip, case="none")
    assert out["recorded"] == ["case removed"] and out["case"] is None
    # The case itself stays (empty) until deleted from the dashboard.
    assert mcp_server.list_cases()["cases"][0]["indicators"] == []


def test_watchlist_tool(_seeded):
    assert mcp_server.watchlist() == {"watched": []}
    assert mcp_server.watchlist("add", "203.0.113.10", 15)["watch"] == {"threshold": 15}
    assert "error" in mcp_server.watchlist("add", "203.0.113.10", 0)
    listed = mcp_server.watchlist("list")["watched"]
    assert [(w["ioc"], w["threshold"], w["score"]) for w in listed] == [("203.0.113.10", 15, 90)]
    assert mcp_server.watchlist("remove", "203.0.113.10")["removed"] == 1
    assert "error" in mcp_server.watchlist("explode")


def test_user_list_tool(_seeded):
    assert mcp_server.user_list() == {"entries": []}
    added = mcp_server.user_list("add", "block", "203.0.113.0/24", "bad range")["added"]
    assert (added["kind"], added["pattern"]) == ("cidr", "203.0.113.0/24")
    assert "error" in mcp_server.user_list("add", "block", "0.0.0.0/0")
    assert "error" in mcp_server.user_list("add", "grey", "203.0.113.10")
    assert mcp_server.user_list("check", pattern="203.0.113.10")["match"]["list"] == "block"
    assert mcp_server.user_list("check", pattern="198.51.100.5")["match"] is None
    assert "error" in mcp_server.user_list("remove")
    assert mcp_server.user_list("remove", entry_id=added["id"]) == {"removed": 1}
    assert "error" in mcp_server.user_list("explode")


# ---------------------------------------------------------------------------
# .env location — an installed MCP server must read the per-user home
# ---------------------------------------------------------------------------

def test_bootstrap_loads_env_from_shadowscope_home(monkeypatch, tmp_path, capsys):
    import os

    home = tmp_path / "home"
    home.mkdir()
    # Key pasted above the template's own empty line: the reported failure mode.
    (home / ".env").write_text("VT_API_KEY=vt-test-key\nABUSECH_AUTH_KEY=abuse-test-key\nABUSECH_AUTH_KEY=\n", encoding="utf-8")
    monkeypatch.setenv("SHADOWSCOPE_HOME", str(home))
    for key in ("VT_API_KEY", "ABUSECH_AUTH_KEY", "SHADOWSCOPE_WORKSPACE"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(_db, "DB_PATH", str(tmp_path / "ioc.db"))
    try:
        mcp_server._bootstrap()
        sources = mcp_server.list_sources()
        assert sources["VirusTotal"]["configured"] is True
        assert sources["MalwareBazaar"]["configured"] is True and sources["URLhaus"]["configured"] is True
        assert sources["Shodan"]["configured"] is False
        # The duplicate is reported by name and line, never by value, to the tool and to stderr.
        assert len(sources["_env_warnings"]) == 1 and "ABUSECH_AUTH_KEY" in sources["_env_warnings"][0]
        err = capsys.readouterr().err
        assert "shadowscope-mcp: ABUSECH_AUTH_KEY" in err and "abuse-test-key" not in err
    finally:
        for key in ("VT_API_KEY", "ABUSECH_AUTH_KEY"):
            os.environ.pop(key, None)
        mcp_server.envfile.load(str(tmp_path / "none.env"))  # reset recorded warnings
    assert "_env_warnings" not in mcp_server.list_sources()


# ---------------------------------------------------------------------------
# triage: local data only
# ---------------------------------------------------------------------------


def test_triage_tool_is_local_and_compact(_isolated_db, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("triage must not enrich")

    for name in ("enrich_ioc", "enrich_ioc_async", "enrich_many", "_run_source"):
        monkeypatch.setattr(mcp_server.enrich, name, boom)
    known = _db.add_or_update_ioc("203.0.113.10", "ip")
    _db.update_last_score(known, 90, 2)
    _db.set_last_opinions(known, 2)
    text = "drop 203.0.113.10\ndrop 203.0.113.10\ndrop 192.0.2.44 from 192.168.1.5\nsee hxxp://new[.]example/x\n"

    out = mcp_server.triage(text)
    assert out["total"] == 4 and out["skipped"]["internal"] == 1 and out["more"] == 0
    assert out["counts"] == {"block": 1, "watch": 0, "ignore": 0, "unknown": 2}
    first = out["results"][0]
    assert set(first) == {"ioc", "type", "seen", "score", "tier", "action", "why"}
    assert (first["ioc"], first["seen"], first["action"], first["tier"]) == ("203.0.113.10", 2, "block", "Critical")
    assert out["summary"].startswith("3 checked locally: 1 block, 0 watch, 0 ignore, 2 unknown.")
    assert "URLhaus feed missing" in out["gaps"]                         # named, not counted as "no hit"

    short = mcp_server.triage(text, top=1, defang_output=True)
    assert len(short["results"]) == 1 and short["more"] == 2
    assert short["results"][0]["ioc"] == "203[.]0[.]113[.]10"


def test_triage_tool_refuses_oversized_text():
    out = mcp_server.triage("x" * (mcp_server._MAX_TEXT + 1))
    assert "too long" in out["error"]


# ---------------------------------------------------------------------------
# delete_ioc: reports first, deletes only when confirmed
# ---------------------------------------------------------------------------


def test_delete_ioc_needs_confirm(_isolated_db):
    ioc_id = _db.add_or_update_ioc("203.0.113.10", "ip")
    _db.add_enrichment(ioc_id, "OTX", {"pulses": 1}, 10)
    _db.add_note(ioc_id, "keep or not?")

    dry = mcp_server.delete_ioc("203[.]0[.]113[.]10")
    assert dry["deleted"] is False and dry["would_remove"]["enrichments"] == 1 and dry["would_remove"]["notes"] == 1
    assert _db.get_ioc_id("203.0.113.10") is not None

    done = mcp_server.delete_ioc("203.0.113.10", confirm=True)
    assert done["deleted"] is True and done["removed"]["notes"] == 1
    assert _db.get_ioc_id("203.0.113.10") is None
    assert mcp_server.delete_ioc("203.0.113.10", confirm=True)["cached"] is False


def test_record_everything_in_one_call_and_nothing_on_bad_input(_seeded):
    ip = "203.0.113.10"
    out = mcp_server.record("203[.]0[.]113[.]10", verdict="malicious", note="c2 beacon in proxy log", case="  op   dec ")
    assert out["recorded"] == ["verdict", "case"] and out["case"] == "op dec"
    assert out["verdict"]["verdict"] == "malicious" and out["verdict"]["note"] == "c2 beacon in proxy log"

    # A bad verdict stops the whole call: no note, no case change.
    bad = mcp_server.record(ip, verdict="pwned", note="should not be stored", case="other")
    assert "verdict must be one of" in bad["error"]
    again = mcp_server.record(ip, note="second look")
    assert [n["body"] for n in again["notes"]] == ["second look"] and again["case"] == "op dec"
    assert again["verdict"]["verdict"] == "malicious"

    assert "nothing to record" in mcp_server.record(ip)["error"]
    assert "nothing to record" in mcp_server.record(ip, verdict=" ", note="  ", case=" ")["error"]
    # Clearing a verdict with a note keeps the note as a free note.
    out = mcp_server.record(ip, verdict="clear", note="was a test host")
    assert out["recorded"] == ["verdict cleared", "note"] and out["verdict"] is None
    assert sorted(n["body"] for n in out["notes"]) == ["second look", "was a test host"]


# ---------------------------------------------------------------------------
# enrich_ioc(only=...): named sources only
# ---------------------------------------------------------------------------


def test_enrich_ioc_only_is_passed_on_and_bad_names_stop_the_call(_isolated_db, monkeypatch):
    seen: list[dict] = []

    async def fake_async(value, ioc_type, **kwargs):
        seen.append(kwargs)
        return {"ioc": value, "type": ioc_type, "final_score": 0, "modules": {}, "only": kwargs.get("only")}

    monkeypatch.setattr(mcp_server.enrich, "enrich_ioc_async", fake_async)
    out = asyncio.run(mcp_server.enrich_ioc("203.0.113.10", only="vt, OTX"))
    assert seen == [{"no_cache": False, "only": ["VirusTotal", "OTX"]}] and out["only"] == ["VirusTotal", "OTX"]

    bad = asyncio.run(mcp_server.enrich_ioc("203.0.113.10", only="banana"))
    assert "unknown source(s): banana" in bad["error"] and "VirusTotal" in bad["sources"]
    asyncio.run(mcp_server.enrich_ioc("203.0.113.10"))
    assert len(seen) == 2 and seen[1] == {"no_cache": False}        # a plain call is unchanged
