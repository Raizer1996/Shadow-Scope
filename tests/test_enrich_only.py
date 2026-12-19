"""``only``: ask the named sources, take every other one from the cache."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from ioc_tool.core import database as _db
from ioc_tool.core import enrich
from ioc_tool.modules import abuseipdb, greynoise, otx, vt
from ioc_tool.ui import cli

IP = "203.0.113.80"


@pytest.fixture
def lab(monkeypatch, tmp_path):
    """A database, and every network source replaced by a counter."""
    monkeypatch.setattr(_db, "DB_PATH", str(tmp_path / "ioc.db"))
    _db.init_db()
    monkeypatch.setenv("URL_HOST_FLOOR", "0")
    calls: list[str] = []

    def fetch(name, payload):
        def run(*args, **kwargs):
            calls.append(name)
            return payload
        return run

    monkeypatch.setattr(vt, "enrich_ip", fetch("VirusTotal", {"last_analysis_stats": {"malicious": 9, "harmless": 60}}), raising=False)
    monkeypatch.setattr(abuseipdb, "enrich_ip", fetch("AbuseIPDB", {"abuseConfidenceScore": 95, "totalReports": 40}))
    monkeypatch.setattr(otx, "enrich", fetch("OTX", {"pulse_info": {"count": 2, "pulses": []}}))
    monkeypatch.setattr(greynoise, "enrich_ip", fetch("GreyNoise", {"noise": True, "classification": "malicious"}))
    # Every other network source: answers nothing, but is counted if asked.
    real_run = enrich._run_source
    counted = {"VirusTotal", "AbuseIPDB", "OTX", "GreyNoise"}

    def run_source(ioc_id, source_key, display_name, fetcher, scorer, **kwargs):
        if display_name not in counted and display_name not in enrich.LOCAL_SOURCES and not enrich._left_out(display_name):
            calls.append(display_name)
            return None
        return real_run(ioc_id, source_key, display_name, fetcher, scorer, **kwargs)

    monkeypatch.setattr(enrich, "_run_source", run_source)
    monkeypatch.setattr(enrich, "_tor_check", lambda value: None)
    return calls


def test_source_names_cover_every_source_the_pipeline_plans():
    text = Path(enrich.__file__).read_text(encoding="utf-8")
    planned = set(re.findall(r"_add(?:_scarce)?\(\s*'([^']+)'", text))
    assert planned and planned == set(enrich.SOURCE_NAMES)
    assert set(enrich.SOURCE_NAMES) >= enrich.LOCAL_SOURCES


def test_resolve_only():
    assert enrich.resolve_only("VT, otx ,,OTX") == (["VirusTotal", "OTX"], [])
    assert enrich.resolve_only(["abuseipdb", "nope", "crtsh"]) == (["AbuseIPDB", "crt.sh"], ["nope"])
    assert enrich.resolve_only("") == ([], []) and enrich.resolve_only(None) == ([], [])


def test_only_asks_the_named_source_and_nothing_else(lab):
    result = enrich.enrich_ioc(IP, "ip", only="abuseipdb")
    assert lab == ["AbuseIPDB"]
    assert result["only"] == ["AbuseIPDB"]
    assert set(result["modules"]) == {"AbuseIPDB"} and result["final_score"] >= 80
    assert not result.get("held")                       # nothing is "held back": the caller chose


def test_the_rest_comes_from_the_store_whatever_its_age(lab, monkeypatch):
    ioc_id = _db.add_or_update_ioc(IP, "ip")
    _db.add_enrichment(ioc_id, greynoise._SOURCE if hasattr(greynoise, "_SOURCE") else "greynoise",
                       {"noise": True, "classification": "malicious"}, 80)
    # Make that stored row a month old: a normal run would refetch it.
    conn = _db.get_db_connection()
    conn.execute("UPDATE enrichments SET timestamp = datetime('now', '-30 days')")
    conn.commit()
    conn.close()

    result = enrich.enrich_ioc(IP, "ip", only=["otx"])
    assert lab == ["OTX"]                                # GreyNoise was not contacted
    assert set(result["modules"]) >= {"OTX", "GreyNoise"}
    assert result["modules"]["GreyNoise"]["score"] == 80

    lab.clear()
    full = enrich.enrich_ioc(IP, "ip")
    assert "GreyNoise" in lab and "AbuseIPDB" in lab     # without ``only`` the old row is refreshed
    assert "only" not in full


def test_a_named_scarce_source_is_asked_even_when_staging_would_hold_it(lab):
    enrich.enrich_ioc(IP, "ip")                          # the free sources say Critical: VirusTotal is held
    assert "VirusTotal" not in lab
    lab.clear()
    result = enrich.enrich_ioc(IP, "ip", only="vt", no_cache=True)
    assert lab == ["VirusTotal"]
    assert "VirusTotal" in result["modules"] and "AbuseIPDB" in result["modules"]   # the latter from the store


def test_unknown_names_stop_before_any_lookup(lab):
    with pytest.raises(ValueError, match="unknown source"):
        enrich.enrich_ioc(IP, "ip", only="virustotal,banana")
    with pytest.raises(ValueError, match="unknown source"):
        enrich.enrich_many([(IP, "ip")], only="banana")
    assert lab == []


def test_batch_passes_only_through(lab):
    results = enrich.enrich_many([(IP, "ip"), ("203.0.113.81", "ip")], only="otx")
    assert sorted(lab) == ["OTX", "OTX"] and all(r["only"] == ["OTX"] for r in results)


def test_cli_only(lab, capsys):
    args = cli.build_parser().parse_args(["enrich", IP, "--only", "abuseipdb,otx"])
    cli.handle_enrich(args)
    out = " ".join(capsys.readouterr().out.split())
    assert sorted(lab) == ["AbuseIPDB", "OTX"]
    assert "Asked only: AbuseIPDB, OTX." in out

    lab.clear()
    with pytest.raises(SystemExit) as stop:
        cli.handle_enrich(cli.build_parser().parse_args(["enrich", IP, "--only", "banana"]))
    assert stop.value.code == 2 and lab == []
    assert "no such source: banana" in " ".join(capsys.readouterr().err.split())
