"""Score calibration from the 2026-12 usage review.

Real cached answers showed two over-fires and one under-fire:

* a whitelisted, top-ranked documentation domain scored 86 Critical: OTX gave
  90 for a pulse with a free-text ``adversary`` and URLhaus gave 80 for one
  dead URL from 2023;
* a fresh phishing URL scored 8 while its host carried the reputation.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from ioc_tool.core import enrich, score
from ioc_tool.web import api


def _stamp(days_ago: int) -> str:
    when = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return when.strftime("%Y-%m-%d %H:%M:%S UTC")


def _host(*urls: tuple[str, int], blacklists: dict | None = None) -> dict:
    return {
        "query_status": "ok",
        "host": "host.example",
        "url_count": str(len(urls)),
        "blacklists": blacklists or {"spamhaus_dbl": "not listed", "surbl": "not listed"},
        "urls": [{"url_status": status, "date_added": _stamp(age)} for status, age in urls],
    }


# ------------------------------------------------------------------ URLhaus


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (_host(("offline", 800)), 25),                       # the 2023 case
        (_host(("offline", 800), ("offline", 200)), 45),
        (_host(("offline", 800), ("offline", 30)), 70),
        (_host(("offline", 800), ("online", 400)), 95),      # serving now wins
        (_host(("offline", 365)), 45),
        (_host(("offline", 90)), 70),
        (_host(), 50),                                       # hit, nothing dated
        (_host(("offline", 800), blacklists={"spamhaus_dbl": "malware_domain", "surbl": "not listed"}), 80),
        (_host(("offline", 800), blacklists={"spamhaus_dbl": "not listed", "surbl": "listed"}), 80),
        (_host(("offline", 800), blacklists={"spamhaus_dbl": "abused_legit_malware", "surbl": "not listed"}), 25),
    ],
)
def test_urlhaus_host_is_scored_by_what_it_serves_now(payload, expected):
    assert score.calculate_urlhaus_score(payload) == expected


def test_urlhaus_host_tolerates_junk_entries():
    payload = _host(("offline", 800))
    payload["urls"] += [None, "x", {"url_status": "offline", "date_added": "not a date"}]
    payload["blacklists"] = "n/a"
    assert score.calculate_urlhaus_score(payload) == 25


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ({"url_status": "online", "date_added": _stamp(900)}, 95),
        ({"url_status": "offline", "date_added": _stamp(10)}, 70),
        ({"url_status": "offline", "date_added": _stamp(400)}, 50),
        ({"url_status": "offline"}, 70),                     # undated: unchanged
        ({"url_status": "unknown", "date_added": _stamp(400)}, 80),
    ],
)
def test_urlhaus_url_lookup(payload, expected):
    assert score.calculate_urlhaus_score({"query_status": "ok", **payload}) == expected


def test_old_urlhaus_host_listing_alone_is_low_not_critical():
    final = score.calculate_final_risk([("URLhaus", score.calculate_urlhaus_score(_host(("offline", 800))))])
    assert score.risk_tier(final) == "Low"


# ---------------------------------------------------------------------- OTX


def _otx(count=50, reputation=0, validation=(), pulses=(), **extra) -> dict:
    return {
        "pulse_info": {"count": count, "pulses": list(pulses)},
        "reputation": reputation,
        "validation": [{"source": v, "name": v} for v in validation],
        **extra,
    }


ATTRIBUTED = [{"adversary": "[Unnamed group]"}, {"malware_families": [{"display_name": "Mirai"}]}]


def test_otx_whitelisted_popular_domain_scores_zero():
    # Shape of the real answer that produced 90: 50 pulses, adversary named,
    # validation = akamai + majestic + whitelist.
    data = _otx(validation=("akamai", "majestic", "whitelist"), pulses=ATTRIBUTED, reputation=None)
    assert score.calculate_otx_score(data) == 0


@pytest.mark.parametrize("mark", ["whitelist", "false_positive"])
def test_otx_benign_validation_beats_everything(mark):
    assert score.calculate_otx_score(_otx(reputation=-9, validation=(mark,), pulses=ATTRIBUTED)) == 0


def test_otx_false_positive_assessment_list_scores_zero():
    data = _otx(pulses=ATTRIBUTED, false_positive=[{"assessment": "accepted"}])
    assert score.calculate_otx_score(data) == 0


@pytest.mark.parametrize("mark", ["majestic", "alexa", "akamai", "ad_network"])
def test_otx_popular_host_is_capped(mark):
    assert score.calculate_otx_score(_otx(validation=(mark,), pulses=ATTRIBUTED)) == 10
    assert score.calculate_otx_score(_otx(validation=(mark,), reputation=-9)) == 10
    assert score.calculate_otx_score(_otx(count=0, validation=(mark,))) == 0


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (_otx(count=50, pulses=ATTRIBUTED), 50),
        (_otx(count=3, pulses=ATTRIBUTED), 50),
        (_otx(count=2, pulses=ATTRIBUTED), 25),
        (_otx(count=50), 35),
        (_otx(count=4), 25),
        (_otx(count=1), 10),
        (_otx(count=0), 0),
        (_otx(count=50, validation=("tor_exits",)), 35),     # not a benign mark
        (_otx(count=5, reputation=-1), 75),
        (_otx(count=1, reputation=-1), 50),
        (_otx(count=0, reputation=-1), 25),
        (_otx(count=0, reputation=-3), 90),
    ],
)
def test_otx_mapping(data, expected):
    assert score.calculate_otx_score(data) == expected


def test_otx_pulses_alone_never_reach_medium_or_corroborate():
    raw = score.calculate_otx_score(_otx(count=50, pulses=ATTRIBUTED))
    weighted = raw * score.SOURCE_WEIGHTS["OTX"]
    assert weighted < score.CORROBORATION_THRESHOLD
    assert score.risk_tier(score.calculate_final_risk([("OTX", raw)])) == "Low"


def test_the_documentation_domain_case_is_no_longer_critical():
    """OTX (whitelisted) + URLhaus (one dead URL, 2023) + URLscan history + old WHOIS."""
    scores = [
        ("OTX", score.calculate_otx_score(_otx(validation=("akamai", "majestic", "whitelist"), pulses=ATTRIBUTED))),
        ("URLhaus", score.calculate_urlhaus_score(_host(("offline", 800)))),
        ("URLscan", 30),
        ("WHOIS", 10),
    ]
    final = score.calculate_final_risk(scores)
    assert final == 24 and score.risk_tier(final) == "Low"      # was 86 Critical


# --------------------------------------------------------------- detail text


def test_detail_lines_carry_the_evidence():
    assert api._ui_detail("URLhaus", 25, _host(("offline", 800), ("offline", 900))).startswith(
        "2 URLs reported · 0 online · newest 20"
    )
    assert api._ui_detail("OTX", 0, _otx(validation=("whitelist",))) == "50 pulses · whitelisted by OTX"
    assert api._ui_detail("OTX", 10, _otx(validation=("majestic",))) == "50 pulses · popular host, pulses discounted"
    assert api._ui_detail("OTX", 35, _otx()) == "50 pulses"
    host = {"host": "evil.example", "type": "domain", "tier": "Critical"}
    assert api._ui_detail("Host", 90, host) == "host evil.example scores 90 Critical"
    assert api._ui_detail("Host", 0, {**host, "allowlisted": True}) == "host evil.example is allowlisted: not looked up"
    assert api._ui_detail("Host", 40, {**host, "tier": "Medium", "degraded": True}).endswith("host lookup incomplete")


# ------------------------------------------------------- URL >= its own host


@pytest.fixture
def db(monkeypatch, tmp_path):
    from ioc_tool.core import database as _db

    monkeypatch.setattr(_db, "DB_PATH", str(tmp_path / "ioc.db"))
    _db.init_db()
    monkeypatch.delenv("ALLOWLIST_DOMAINS", raising=False)
    monkeypatch.delenv("ALLOWLIST_CIDRS", raising=False)
    monkeypatch.delenv("URL_HOST_FLOOR", raising=False)
    return _db


def _plan(monkeypatch, per_type: dict[str, list[tuple[str, int]]], unavailable: dict[str, list] | None = None):
    """Replace the source fan-out: ``{ioc_type: [(source, score), ...]}``."""
    asked: list[tuple[str, str]] = []

    def build(value, ioc_type, ioc_id):
        asked.append((value, ioc_type))

        async def one(name, src_score):
            return (name, {"stub": True}, src_score, True)

        async def missing(item):
            return item

        tasks = [(name, one(name, s)) for name, s in per_type.get(ioc_type, [])]
        tasks += [(u.display_name, missing(u)) for u in (unavailable or {}).get(ioc_type, [])]
        return tasks, {name for name, _ in tasks}

    monkeypatch.setattr(enrich, "_build_enrich_tasks", build)
    return asked


URL = "https://login.evil.example/verify.php?id=7"


def test_url_takes_its_hosts_score_when_that_is_higher(db, monkeypatch):
    asked = _plan(monkeypatch, {"url": [("URL", 16)], "domain": [("Feodo", 95)]})
    result = enrich.enrich_ioc(URL, "url")
    assert asked == [(URL, "url"), ("login.evil.example", "domain")]
    assert result["final_score"] == 95 and result["via_host"] == "login.evil.example"
    assert result["modules"]["Host"] == {
        "score": 95,
        "data": {"host": "login.evil.example", "type": "domain", "tier": "Critical",
                 "opinions": 1, "allowlisted": False, "degraded": False},
    }
    assert "Feodo" not in result["modules"]            # host sources are not copied in
    assert "_score_ok" not in result
    conn = db.get_db_connection()
    ioc_id, last = conn.execute("SELECT id, last_score FROM iocs WHERE value = ?", (URL,)).fetchone()
    assert last == 95
    # One history point, the final one: the URL's own 8 is never recorded.
    assert [r[0] for r in conn.execute(
        "SELECT score FROM score_history WHERE ioc_id = ?", (ioc_id,)
    )] == [95]


def test_url_keeps_its_own_score_when_the_host_is_quieter(db, monkeypatch):
    _plan(monkeypatch, {"url": [("URLhaus", 95)], "domain": [("OTX", 35)]})
    result = enrich.enrich_ioc(URL, "url")
    assert result["final_score"] == 90                 # 95 * 0.95
    assert result["modules"]["Host"]["score"] == 25    # 35 * 0.7 = 24.5, rounded half-up


def test_url_on_a_raw_ip_uses_the_ip(db, monkeypatch):
    asked = _plan(monkeypatch, {"ip": [("AbuseIPDB", 100)]})
    result = enrich.enrich_ioc("http://203.0.113.9:8080/a.exe", "url")
    assert ("203.0.113.9", "ip") in asked
    assert result["final_score"] == 90 and result["modules"]["Host"]["data"]["type"] == "ip"


def test_allowlisted_host_adds_nothing(db, monkeypatch):
    monkeypatch.setenv("ALLOWLIST_DOMAINS", "partner.example")
    asked = _plan(monkeypatch, {"url": [("URL", 16)], "domain": [("Feodo", 95)]})
    result = enrich.enrich_ioc("https://portal.partner.example/login", "url")
    # The URL itself is allowlisted through its host: nothing is looked up at all.
    assert result["allowlisted"] is True and asked == [] and "Host" not in result["modules"]


def test_degraded_host_lookup_marks_the_url_degraded(db, monkeypatch):
    gone = enrich.Unavailable("VirusTotal", "rate_limited", True)
    asked = _plan(monkeypatch, {"url": [("URL", 16)], "domain": [("OTX", 35)]}, unavailable={"domain": [gone]})
    result = enrich.enrich_ioc(URL, "url")
    assert len(asked) == 2
    assert result["degraded"] is True and result["unavailable"] == {"VirusTotal": "rate_limited"}
    assert result["modules"]["Host"]["data"]["degraded"] is True
    # A possibly understated floor is not written to history.
    assert db.get_db_connection().execute(
        "SELECT last_score FROM iocs WHERE value = ?", (URL,)
    ).fetchone()[0] is None


def test_host_floor_can_be_switched_off(db, monkeypatch):
    monkeypatch.setenv("URL_HOST_FLOOR", "0")
    asked = _plan(monkeypatch, {"url": [("URL", 16)], "domain": [("Feodo", 95)]})
    result = enrich.enrich_ioc(URL, "url")
    assert asked == [(URL, "url")] and "Host" not in result["modules"]
    assert result["final_score"] == 8 and "_score_ok" not in result
    assert db.get_db_connection().execute(
        "SELECT last_score FROM iocs WHERE value = ?", (URL,)
    ).fetchone()[0] == 8


def test_stream_path_applies_the_same_floor(db, monkeypatch):
    _plan(monkeypatch, {"url": [("URL", 16)], "domain": [("Feodo", 95)]})

    async def run():
        return [ev async for ev in enrich.enrich_ioc_stream(URL, "url")]

    final = asyncio.run(run())[-1]
    assert final["event"] == "final"
    assert final["result"]["final_score"] == 95 and final["result"]["modules"]["Host"]["score"] == 95


def test_domains_and_ips_are_not_affected(db, monkeypatch):
    asked = _plan(monkeypatch, {"domain": [("Feodo", 95)]})
    result = enrich.enrich_ioc("login.evil.example", "domain")
    assert asked == [("login.evil.example", "domain")] and "Host" not in result["modules"]


# ----------------------------------------------- cached views keep the floor


def _store(db, value, ioc_type, source, score_value, data):
    ioc_id = db.add_or_update_ioc(value, ioc_type)
    db.add_enrichment(ioc_id, source, data, score_value)
    return ioc_id


def test_cached_views_rebuild_the_host_floor(db):
    host_id = _store(db, "login.evil.example", "domain", "urlhaus", 95, {"url_status": "online"})
    url_id = _store(db, URL, "url", "urlinfo", 16, {"host": "login.evil.example", "path": "/verify.php"})
    assert host_id != url_id

    modules, scores = api._build_modules_from_cache(url_id)
    assert modules["Host"]["score"] == 90 and modules["Host"]["data"]["tier"] == "Critical"
    assert ("Host", 90) not in scores                  # a floor, not a corroborating source
    assert api._cached_final(modules, scores) == 90
    assert api.show_cached(ioc=URL, defang=False)["final_score"] == 90

    # The host on its own is unaffected, and so is a URL whose host was never looked up.
    host_modules, host_scores = api._build_modules_from_cache(host_id)
    assert "Host" not in host_modules and api._cached_final(host_modules, host_scores) == 90
    other = _store(db, "https://quiet.example/a", "url", "urlinfo", 16, {"host": "quiet.example"})
    assert "Host" not in api._build_modules_from_cache(other)[0]


def test_cached_floor_earns_no_corroboration_bonus(db):
    _store(db, "login.evil.example", "domain", "urlhaus", 70, {"url_status": "offline"})
    url_id = _store(db, URL, "url", "urlhaus", 70, {"url_status": "offline"})
    _store(db, URL, "url", "urlinfo", 16, {"host": "login.evil.example"})
    modules, scores = api._build_modules_from_cache(url_id)
    # 70 * 0.95 = 66.5 -> 67 for both; one source of the URL's own, so no +10.
    assert modules["Host"]["score"] == 67 and api._cached_final(modules, scores) == 67


def test_cached_floor_respects_the_switch(db, monkeypatch):
    _store(db, "login.evil.example", "domain", "urlhaus", 95, {"url_status": "online"})
    url_id = _store(db, URL, "url", "urlinfo", 16, {"host": "login.evil.example"})
    monkeypatch.setenv("URL_HOST_FLOOR", "0")
    modules, scores = api._build_modules_from_cache(url_id)
    assert "Host" not in modules and api._cached_final(modules, scores) == 8

