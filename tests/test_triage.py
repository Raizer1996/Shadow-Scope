"""Triage: rank indicators from local data only (``core.triage``).

Every test runs against lists, feeds and a database built in a temporary
folder. After that setup the network entry points are replaced by functions
that fail the test, so a triage that tried to look anything up would show.
"""

from __future__ import annotations

import io
import json

import pytest

from ioc_tool.core import database as _db
from ioc_tool.core import enrich, feeds, http, triage, userlists
from ioc_tool.modules import feodo, kev, sslbl, tor
from ioc_tool.ui import cli
from tests.test_feeds import THREATFOX_CSV, URLHAUS_CSV, _Resp, _zip

FEODO_IP = "203.0.113.50"
TOR_IP = "203.0.113.60"
TFOX_IP = "198.51.100.9"          # ThreatFox feed, confidence 100
QUIET_IP = "192.0.2.200"          # nothing knows it
SHA1 = "aa" * 20
CVE = "CVE-2024-3400"
LIVE_URL = "http://bad.example/a.exe"        # URLhaus feed, online
HOST_ONLY_URL = "http://c2.bad.example/new"  # not in a feed; its host is (ThreatFox)


@pytest.fixture
def local(monkeypatch, tmp_path):
    """Lists, feeds and a database on disk; then the network is forbidden."""
    monkeypatch.setattr(_db, "DB_PATH", str(tmp_path / "ioc.db"))
    _db.init_db()

    files = {
        feodo: [{"ip_address": FEODO_IP, "port": 443, "status": "online", "malware": "Emotet"}],
        sslbl: [{"SHA1": SHA1, "Listingreason": "Dridex C2", "Listingdate": "2026-12-01"}],
        kev: {"vulnerabilities": [{
            "cveID": CVE, "vendorProject": "Palo Alto Networks", "product": "PAN-OS",
            "knownRansomwareCampaignUse": "Known",
        }]},
    }
    for module, payload in files.items():
        path = tmp_path / f"{module.__name__.rsplit('.', 1)[-1]}.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        monkeypatch.setattr(module, "CACHE_FILE", str(path))
    tor_file = tmp_path / "tor_nodes.txt"
    tor_file.write_text(f"{TOR_IP}\n203.0.113.61\n", encoding="utf-8")
    monkeypatch.setattr(tor, "CACHE_FILE", str(tor_file))

    monkeypatch.setenv("SHADOWSCOPE_FEEDS", "auto")
    bodies = {"urlhaus-api": URLHAUS_CSV.encode(), "threatfox-api": _zip("full.csv", THREATFOX_CSV)}
    monkeypatch.setattr(
        http, "get", lambda key, address, **kw: _Resp(next(b for h, b in bodies.items() if h in address)),
    )
    assert all(r["ok"] for r in feeds.update_all())

    def forbidden(*args, **kwargs):
        raise AssertionError("triage must not use the network or start a lookup")

    for target, name in (
        (http, "get"), (http, "post"), (http, "request"),
        (enrich, "enrich_ioc"), (enrich, "enrich_ioc_async"), (enrich, "enrich_many"), (enrich, "_run_source"),
        (feodo, "refresh_blocklist"), (sslbl, "refresh_blocklist"), (tor, "update_tor_list"),
        (kev, "_download_catalog"), (feeds, "update"),
    ):
        monkeypatch.setattr(target, name, forbidden)
    return tmp_path


def _cached(value: str, ioc_type: str, score: int | None, opinions: int | None = None, verdict: str | None = None):
    ioc_id = _db.add_or_update_ioc(value, ioc_type)
    if score is not None:
        _db.update_last_score(ioc_id, score, 2)
    if opinions is not None:
        _db.set_last_opinions(ioc_id, opinions)
    if verdict:
        _db.set_verdict(ioc_id, verdict)
    return ioc_id


# ---------------------------------------------------------------------------
# Finding and counting
# ---------------------------------------------------------------------------


def test_find_counts_every_form_of_an_indicator():
    text = (
        f"deny {QUIET_IP} port 22\n"
        "deny 192[.]0[.]2[.]200 port 23\n"
        f"deny {QUIET_IP}:8080\n"
        "GET hxxp://bad[.]example/a.exe, then http://bad.example/a.exe.\n"
        f"cert {SHA1.upper()} and {SHA1}\n"
        "patch cve-2024-3400 (CVE-2024-3400)\n"
        "resolver asked for c2.bad.example twice: c2.bad.example\n"
    )
    found = {(value, ioc_type): seen for value, ioc_type, seen in triage.find(text)}
    assert found[(QUIET_IP, "ip")] == 3
    assert found[(LIVE_URL, "url")] == 2
    assert found[(SHA1, "hash")] == 2
    assert found[(CVE, "cve")] == 2
    assert found[("c2.bad.example", "domain")] == 2
    assert ("bad.example", "domain") not in found          # only ever seen as that URL's host
    assert triage.find("") == [] and triage.find("nothing here") == []


@pytest.mark.parametrize("value, ioc_type, internal", [
    ("10.1.2.3", "ip", True),
    ("192.168.1.189", "ip", True),
    ("127.0.0.1", "ip", True),
    ("100.83.143.47", "ip", True),            # carrier NAT range (Tailscale)
    ("169.254.10.10", "ip", True),
    ("printer.local", "domain", True),
    ("nas.home.arpa", "domain", True),
    ("http://192.168.1.1/admin", "url", True),
    ("http://intranet.corp/x", "url", True),
    (QUIET_IP, "ip", False),
    ("bad.example", "domain", False),
    (LIVE_URL, "url", False),
    (SHA1, "hash", False),
])
def test_internal_indicators(value, ioc_type, internal):
    assert (triage.internal_reason(value, ioc_type) is not None) is internal


# ---------------------------------------------------------------------------
# One indicator against local data
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value, ioc_type, score, tier, action, source, why", [
    (FEODO_IP, "ip", 95, "Critical", "block", "Feodo", "Feodo: Emotet C2, online"),
    (TOR_IP, "ip", 50, "Medium", "watch", "TOR", "Tor exit node"),
    (TFOX_IP, "ip", 67, "High", "block", "ThreatFox", "ThreatFox feed: Cobalt Strike (botnet_cc, confidence 100)"),
    (LIVE_URL, "url", 90, "Critical", "block", "URLhaus", "URLhaus feed: online, malware_download, exe/Mozi"),
    ("bad.example", "domain", 90, "Critical", "block", "URLhaus", "URLhaus feed: 1 of 2 URLs online"),
    (SHA1, "hash", 95, "Critical", "block", "SSLBL", "SSLBL: Dridex C2"),
    (CVE, "cve", 100, "Critical", "block", "KEV", "KEV: exploited, Palo Alto Networks PAN-OS, used by ransomware"),
])
def test_local_hits_score_like_a_live_lookup(local, value, ioc_type, score, tier, action, source, why):
    view = triage.check_local(value, ioc_type)
    assert (view["score"], view["tier"], view["action"]) == (score, tier, action)
    assert source in view["sources"] and why in view["why"]
    assert view["known"] is True and view["cached"] is False


def test_nothing_known_is_unknown_not_safe(local):
    view = triage.check_local(QUIET_IP, "ip")
    assert (view["score"], view["tier"], view["action"]) == (0, "Unknown", "unknown")
    assert view["known"] is False and view["why"] == [] and view["sources"] == []


def test_a_url_is_never_better_than_its_host(local):
    view = triage.check_local(HOST_ONLY_URL, "url")
    assert view["score"] == 56 and view["action"] == "watch"        # ThreatFox 80 x 0.7 on the host
    assert view["sources"] == ["Host"]
    assert view["why"] == ["host c2.bad.example: ThreatFox feed: AsyncRAT (botnet_cc, confidence 60)"]


def test_two_strong_local_sources_corroborate(local):
    url = "http://bad.example/gate.php"                  # ThreatFox URL (75) on a URLhaus host
    view = triage.check_local(url, "url")
    assert view["sources"] == ["ThreatFox", "Host"]
    assert view["score"] == 90                             # host floor (URLhaus host online)


def test_your_lists_come_first(local, monkeypatch):
    userlists.add("block", QUIET_IP, "seen in the incident")
    view = triage.check_local(QUIET_IP, "ip")
    assert (view["score"], view["action"]) == (100, "block") and "Blocklist" in view["sources"]

    userlists.add("allow", FEODO_IP)
    view = triage.check_local(FEODO_IP, "ip")
    assert view["allowlisted"] is True and (view["score"], view["tier"], view["action"]) == (0, "Safe", "ignore")
    assert view["why"] == [f"on your allowlist ({FEODO_IP})"]

    monkeypatch.setenv("ALLOWLIST_CIDRS", "203.0.113.60/32")
    assert triage.check_local(TOR_IP, "ip")["action"] == "ignore"


@pytest.mark.parametrize("score, opinions, verdict, tier, action", [
    (72, 2, None, "High", "block"),
    (35, 1, None, "Low", "watch"),
    (0, 3, None, "Safe", "ignore"),             # looked up, sources know it, nothing against it
    (0, 0, None, "Unknown", "unknown"),         # looked up, nobody knew it
    (0, None, None, "Safe", "ignore"),          # old row without an opinion count
    (85, 2, "benign", "Critical", "ignore"),    # your verdict decides
    (85, 2, "false_positive", "Critical", "ignore"),
    (0, 0, "malicious", "Unknown", "block"),
    (5, 1, "suspicious", "Safe", "watch"),
])
def test_cache_and_verdict(local, score, opinions, verdict, tier, action):
    _cached(QUIET_IP, "ip", score, opinions, verdict)
    view = triage.check_local(QUIET_IP, "ip")
    assert (view["score"], view["tier"], view["action"]) == (score, tier, action)
    assert view["cached"] is True and view["known"] is True
    assert any(w.startswith("looked up ") and f": {score} (" in w for w in view["why"])
    assert (f"your verdict: {verdict}" in view["why"]) is bool(verdict)


def test_a_fresh_local_hit_beats_an_old_clean_score(local):
    _cached(FEODO_IP, "ip", 0, 2)
    view = triage.check_local(FEODO_IP, "ip")
    assert (view["score"], view["action"]) == (95, "block")
    assert view["why"][0].startswith("Feodo:") and view["why"][1].startswith("looked up ")


# ---------------------------------------------------------------------------
# The run
# ---------------------------------------------------------------------------

LOG = (
    f"fw drop src={QUIET_IP}\nfw drop src={QUIET_IP}\nfw drop src={QUIET_IP}\nfw drop src={QUIET_IP}\n"
    f"fw allow src=192.168.1.189 dst={FEODO_IP}\n"
    f"fw allow src=10.0.0.5 dst={FEODO_IP}\n"
    f"proxy GET {LIVE_URL}\n"
    f"proxy GET {HOST_ONLY_URL}\n"
    f"ids alert {TOR_IP} scanning, {TOR_IP} again, {TOR_IP} again\n"
    "dns query never-seen.example\n"
    f"advisory {CVE}\n"
)


def test_triage_ranks_counts_and_skips_internal(local):
    result = triage.triage(LOG)
    order = [(e["ioc"], e["action"], e["seen"]) for e in result["results"]]
    assert order == [
        (CVE, "block", 1),
        (FEODO_IP, "block", 2),
        (LIVE_URL, "block", 1),
        (HOST_ONLY_URL, "watch", 1),
        (TOR_IP, "watch", 3),
        (QUIET_IP, "unknown", 4),              # among equals the most seen first
        ("never-seen.example", "unknown", 1),
    ]
    assert result["total"] == 9 and result["skipped"] == {"internal": 2, "over_limit": 0}
    assert result["counts"] == {"block": 3, "watch": 2, "ignore": 0, "unknown": 2}
    assert result["local_data"]["gaps"] == []
    assert result["summary"] == (
        "7 checked locally: 3 block, 2 watch, 0 ignore, 2 unknown. 2 internal skipped. "
        "Unknown = no local data on it; a live lookup is a separate step."
    )
    assert all(isinstance(e["why"], str) for e in result["results"])


def test_triage_reads_and_writes_nothing_else(local):
    _cached(QUIET_IP, "ip", 10, 1)
    db_file = local / "ioc.db"
    before = db_file.read_bytes()
    triage.triage(LOG)                          # the fixture fails the test on any lookup or download
    assert db_file.read_bytes() == before


def test_allowlisted_go_last(local):
    userlists.add("allow", "never-seen.example")
    result = triage.triage(LOG)
    assert result["results"][-1]["ioc"] == "never-seen.example"
    assert result["counts"]["ignore"] == 1


def test_more_than_the_limit_is_counted_not_checked(local, monkeypatch):
    monkeypatch.setattr(triage, "MAX_INDICATORS", 3)
    result = triage.triage(LOG)
    assert len(result["results"]) == 3 and result["skipped"]["over_limit"] == 4
    assert "4 over the limit of 3 not checked" in result["summary"]


def test_missing_local_data_is_named_not_counted_as_no_hit(monkeypatch, tmp_path):
    monkeypatch.setattr(_db, "DB_PATH", str(tmp_path / "ioc.db"))
    _db.init_db()
    for module in (feodo, sslbl, kev, tor):
        monkeypatch.setattr(module, "CACHE_FILE", str(tmp_path / "absent"))
    monkeypatch.setenv("SHADOWSCOPE_FEEDS", "auto")
    result = triage.triage(f"seen {FEODO_IP}")
    assert result["results"][0]["action"] == "unknown"
    assert result["local_data"]["gaps"] == [
        "Feodo list missing", "SSLBL list missing", "Tor exits list missing", "CISA KEV list missing",
        "URLhaus feed missing", "ThreatFox feed missing",
    ]
    assert "Gaps in local data (shadowscope feeds update): Feodo list missing, " in result["summary"]
    assert result["local_data"]["lists"]["Feodo"] == {"present": False, "age_hours": None, "fresh": False}

    monkeypatch.setenv("SHADOWSCOPE_FEEDS", "off")
    gaps = triage.triage(f"seen {FEODO_IP}")["local_data"]["gaps"]
    assert "offline feeds switched off (SHADOWSCOPE_FEEDS=off)" in gaps
    assert not any("feed missing" in g for g in gaps)


def test_an_old_feed_is_reported(local, monkeypatch):
    monkeypatch.setenv("SHADOWSCOPE_FEED_TTL_HOURS", "0.000001")
    import time

    time.sleep(0.05)
    gaps = triage.triage(f"seen {FEODO_IP}")["local_data"]["gaps"]
    assert any(g.startswith("URLhaus feed ") and g.endswith(" h old") for g in gaps)


def test_an_old_list_is_reported_in_days(local):
    import os
    import time

    old = time.time() - 5 * 86400
    os.utime(feodo.CACHE_FILE, (old, old))
    result = triage.triage(f"seen {FEODO_IP}")
    assert result["results"][0]["action"] == "block"            # an old list is still read
    assert result["local_data"]["gaps"] == ["Feodo list 5 days old"]


# ---------------------------------------------------------------------------
# Live results folded in (the explicit second step)
# ---------------------------------------------------------------------------


def test_apply_live(local):
    entry = triage.triage(f"x {QUIET_IP} x")["results"][0]
    live = {
        "ioc": QUIET_IP, "type": "ip", "final_score": 85, "opinions": 2,
        "modules": {"AbuseIPDB": {"score": 90, "data": {}}, "OTX": {"score": 40, "data": {}}, "rDNS": {"score": 0}},
        "unavailable": {"VirusTotal": "rate_limited"},
    }
    out = triage.apply_live(entry, live)
    assert (out["score"], out["tier"], out["action"], out["live"]) == (85, "Critical", "block", True)
    assert out["why"] == "live: 85 (Critical) from AbuseIPDB 90, OTX 40; did not answer: VirusTotal"
    assert entry["action"] == "unknown"                     # the local entry is left as it was

    clean = triage.apply_live(entry, {"ioc": QUIET_IP, "final_score": 0, "opinions": 3, "modules": {}})
    assert (clean["tier"], clean["action"]) == ("Safe", "ignore")
    nobody = triage.apply_live(entry, {"ioc": QUIET_IP, "final_score": 0, "opinions": 0, "modules": {}})
    assert (nobody["tier"], nobody["action"]) == ("Unknown", "unknown")
    allowed = triage.apply_live(entry, {"ioc": QUIET_IP, "final_score": 0, "allowlisted": True})
    assert allowed["action"] == "ignore"


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


@pytest.fixture
def log_file(local):
    path = local / "fw.log"
    path.write_text(LOG, encoding="utf-8")
    return str(path)


def _args(*argv: str):
    return cli.build_parser().parse_args(["triage", *argv])


def test_cli_table(log_file, capsys):
    cli.handle_triage(_args(log_file))
    out = capsys.readouterr().out
    assert "Triage: top 7 of 7" in out and "block" in out and "unknown" in out
    assert "7 checked locally: 3 block, 2 watch, 0 ignore, 2 unknown." in " ".join(out.split())
    assert "Add --live" in out


def test_cli_json_top_and_defang(log_file, capsys):
    cli.handle_triage(_args(log_file, "--json", "--top", "2", "--defang"))
    out = json.loads(capsys.readouterr().out)
    assert out["total"] == 9 and out["shown"] == 2 and out["live_lookups"] == 0
    assert [e["ioc"] for e in out["results"]] == [CVE, "203[.]0[.]113[.]50"]
    assert out["counts"]["block"] == 3 and out["local_data"]["gaps"] == []

    cli.handle_triage(_args(log_file, "--json", "--top", "0"))
    assert json.loads(capsys.readouterr().out)["shown"] == 7


def test_cli_reads_stdin(local, capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(f"alert {FEODO_IP}\n"))
    cli.handle_triage(_args("-", "--json"))
    out = json.loads(capsys.readouterr().out)
    assert out["results"][0]["action"] == "block"


def test_cli_missing_file_and_empty_text(local, capsys, tmp_path):
    with pytest.raises(SystemExit) as stop:
        cli.handle_triage(_args(str(tmp_path / "nope.log")))
    assert stop.value.code == 2
    empty = tmp_path / "empty.log"
    empty.write_text("just words\n", encoding="utf-8")
    capsys.readouterr()
    cli.handle_triage(_args(str(empty)))
    assert "No indicators found." in capsys.readouterr().out


def test_cli_live_is_an_explicit_second_step(log_file, capsys, monkeypatch):
    asked: list[list[tuple[str, str]]] = []

    def fake_many(iocs, **kwargs):
        asked.append(list(iocs))
        return [
            {"ioc": value, "type": ioc_type, "final_score": 88 if value == QUIET_IP else 0,
             "opinions": 2, "modules": {"AbuseIPDB": {"score": 98 if value == QUIET_IP else 0}}}
            for value, ioc_type in iocs
        ]

    monkeypatch.setattr(enrich, "enrich_many", fake_many)
    userlists.add("allow", "never-seen.example")
    cli.handle_triage(_args(log_file, "--json", "--top", "0", "--live"))
    out = json.loads(capsys.readouterr().out)
    assert len(asked) == 1
    assert ("never-seen.example", "domain") not in asked[0]       # allowlisted: never sent
    assert ("192.168.1.189", "ip") not in asked[0] and len(asked[0]) == 6
    assert out["live_lookups"] == 6
    by_ioc = {e["ioc"]: e for e in out["results"]}
    assert by_ioc[QUIET_IP]["action"] == "block" and by_ioc[QUIET_IP]["live"] is True
    assert by_ioc[QUIET_IP]["why"].startswith("live: 88 (Critical) from AbuseIPDB 98")
    assert out["results"][0]["ioc"] == QUIET_IP                   # ranked again with the live score
    assert out["counts"]["unknown"] == 0

    asked.clear()
    cli.handle_triage(_args(log_file, "--json", "--top", "2", "--live"))
    assert [len(batch) for batch in asked] == [2]                 # only what is shown is looked up
