"""Search across the local cache + saved filters (core.search, /api/ui/search, /api/ui/filters)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from ioc_tool.core import database as _db
from ioc_tool.core import search as search_mod
from ioc_tool.web import api

client = TestClient(api.app)


@pytest.fixture
def db(monkeypatch, tmp_path):
    monkeypatch.delenv("SHADOWSCOPE_API_TOKEN", raising=False)
    monkeypatch.setattr(_db, "DB_PATH", str(tmp_path / "ioc.db"))
    _db.init_db()
    ids = {}

    def add(value, kind, score, **sources):
        ids[value] = _db.add_or_update_ioc(value, kind)
        if score is not None:
            _db.update_last_score(ids[value], score, 2)
        for source, data in sources.items():
            _db.add_enrichment(ids[value], source, data, score or 0)
        return ids[value]

    add("203.0.113.10", "ip", 90, threatfox={"malware": "win.emotet", "tags": ["epoch5"]},
        shodan={"org": "Bulletproof Hosting Ltd", "hostnames": ["mail.evil.example"]})
    add("evil.example", "domain", 70, whois={"registrar": "Shady Registrar LLC"})
    add("http://evil.example/login.php", "url", 55)
    add("198.51.100.5", "ip", 10)
    add("192.0.2.77", "ip", None)
    _db.set_verdict(ids["203.0.113.10"], "malicious", "confirmed by EDR")
    _db.add_note(ids["evil.example"], "seen in the invoice phishing mail")
    _db.tag_ioc(ids["evil.example"], case="op-nov")
    _db.tag_ioc(ids["203.0.113.10"], tag="c2")
    _db.watch_add(ids["198.51.100.5"], 20)
    return ids


def _find(**params):
    r = client.get("/api/ui/search", params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _values(**params):
    return [row["ioc"] for row in _find(**params)["rows"]]


def test_parse_terms_quotes_refang_dedup_and_cap():
    assert search_mod.parse_terms('  Emotet "invoice phishing" emotet ') == ["emotet", "invoice phishing"]
    assert search_mod.parse_terms("203[.]0[.]113[.]10 hxxp://evil[.]example") == [
        "203.0.113.10", "http://evil.example",
    ]
    assert len(search_mod.parse_terms(" ".join(f"w{n}" for n in range(30)))) == search_mod.MAX_TERMS


def test_empty_query_lists_everything_by_score_unscored_last(db):
    out = _find()
    assert out["total"] == 5
    assert [r["ioc"] for r in out["rows"]] == [
        "203.0.113.10", "evil.example", "http://evil.example/login.php", "198.51.100.5", "192.0.2.77",
    ]
    top = out["rows"][0]
    assert (top["score"], top["tier"], top["verdict"], top["watched"]) == (90, "Critical", "malicious", False)
    assert out["rows"][-1]["score"] is None and out["rows"][-1]["tier"] is None


def test_text_matches_each_place_and_says_where(db):
    def where(q, **params):
        return {r["ioc"]: r["matched"] for r in _find(q=q, **params)["rows"]}

    assert where("evil.example") == {
        "evil.example": ["indicator"],
        "http://evil.example/login.php": ["indicator"],
    }
    assert where("evil.example", deep="true") == {
        "evil.example": ["indicator"],
        "http://evil.example/login.php": ["indicator"],
        "203.0.113.10": ["source data: shodan"],
    }
    assert where("EDR") == {"203.0.113.10": ["verdict"]}
    assert where('"invoice phishing"') == {"evil.example": ["note"]}
    assert where("op-nov") == {"evil.example": ["case"]}
    assert where("c2") == {"203.0.113.10": ["tag"]}
    assert where("emotet") == {"203.0.113.10": ["source field"]}
    assert where("emotet", deep="true") == {"203.0.113.10": ["source field", "source data: threatfox"]}
    assert where("bulletproof") == {}                      # raw source text is opt-in
    assert where("bulletproof", deep="true") == {"203.0.113.10": ["source data: shodan"]}
    assert where("zzz-not-there") == {}


def test_words_are_anded_and_deep_is_opt_in(db):
    assert _values(q="evil login") == ["http://evil.example/login.php"]
    assert _values(q="emotet shady") == []
    assert _values(q="bulletproof") == [] and _values(q="bulletproof", deep="false") == []
    assert _values(q="bulletproof", deep="true") == ["203.0.113.10"]
    assert _values(q="emotet") == ["203.0.113.10"]                # the field index, not the raw text
    assert search_mod.search("bulletproof")["rows"] == []         # the function's own default too


def test_text_matches_whole_words_only(db):
    """The review's case: ``tor`` matched every row through "vector", "monitor", "history"."""
    ids = db
    _db.add_note(ids["198.51.100.5"], "attack vector unclear, monitor the history")
    _db.add_note(ids["192.0.2.77"], "Tor exit node (tor-exit list)")
    _db.add_enrichment(ids["evil.example"], "otx", {"description": "Registrar history, a factory default"}, 0)
    _db.add_enrichment(ids["203.0.113.10"], "abuseipdb", {"isTor": True, "usageType": "Tor exit"}, 0)

    assert _values(q="tor") == ["192.0.2.77"]
    assert _values(q="TOR", deep="true") == ["203.0.113.10", "192.0.2.77"]     # "Tor exit", not the isTor key
    assert _values(q="vect") == [] and _values(q="vector") == ["198.51.100.5"]
    # A * at an end lifts the limit on that side.
    assert _values(q="vect*") == ["198.51.100.5"]
    assert _values(q="*tor") == ["198.51.100.5", "192.0.2.77"]                 # vector, monitor / tor
    assert _values(q="*isto*") == ["198.51.100.5"]                               # history
    assert _values(q="*") == [] or _find(q="*")["terms"] == []                   # a lone * is no term
    # Separators end a word: underscore, dot, hyphen.
    assert _values(q="epoch5") == ["203.0.113.10"]
    assert _values(q="win") == ["203.0.113.10"]                                  # win.emotet
    assert _values(q="nov") == ["evil.example"]                                  # case op-nov
    assert _values(q="exit") == ["192.0.2.77"]
    # A phrase is held to the same rule at its ends.
    assert _values(q='"exit node"') == ["192.0.2.77"]
    assert _values(q='"xit node"') == []


def test_an_indicator_is_still_found_by_any_part(db):
    assert _values(q="113.10") == ["203.0.113.10"]
    assert _values(q="vil.exam") == ["evil.example", "http://evil.example/login.php"]
    assert _values(q="login.php") == ["http://evil.example/login.php"]


def test_terms_that_do_not_end_in_a_letter_have_no_boundary_there(db):
    _db.add_note(db["198.51.100.5"], "dropped payload.exe and c2.bad.example/gate")
    assert _values(q=".exe") == ["198.51.100.5"]
    assert _values(q="c2.bad.example/") == ["198.51.100.5"]
    assert _values(q="payload") == ["198.51.100.5"] and _values(q="ayload.exe") == []


def test_verdict_word_and_non_ascii_text(db):
    _db.set_verdict(db["198.51.100.5"], "false_positive", "наш сканер")
    assert _values(q="false") == ["198.51.100.5"]
    assert _values(q="сканер") == ["198.51.100.5"] and _values(q="скан") == []


def test_like_wildcards_in_the_query_are_literal(db):
    assert _values(q="%") == []
    assert _values(q="203_0") == []
    assert _values(q="login.php") == ["http://evil.example/login.php"]


def test_structured_filters(db):
    assert _values(type="ip") == ["203.0.113.10", "198.51.100.5", "192.0.2.77"]
    assert _values(type="domain,url") == ["evil.example", "http://evil.example/login.php"]
    assert _values(min_score=60) == ["203.0.113.10", "evil.example"]
    assert _values(max_score=10) == ["198.51.100.5", "192.0.2.77"]
    assert _values(verdict="malicious") == ["203.0.113.10"]
    assert _values(verdict="any") == ["203.0.113.10"]
    assert "203.0.113.10" not in _values(verdict="none") and len(_values(verdict="none")) == 4
    assert _values(case="op-nov") == ["evil.example"]
    assert _values(case="any") == ["evil.example"]
    assert len(_values(case="none")) == 4
    assert _values(watched="true") == ["198.51.100.5"]
    assert _values(has_notes="true") == ["evil.example"]
    assert _values(q="evil", type="url", min_score=50) == ["http://evil.example/login.php"]
    assert _values(since_days=1)[0] == "203.0.113.10" and len(_values(since_days=1)) == 5


def _snapshot(ioc_id, score, version=2):
    """Append one score-history point directly (the writer skips repeats made within its dedup window)."""
    conn = _db.get_db_connection()
    conn.execute("INSERT INTO score_history (ioc_id, score, recorded_at, score_version) "
                 "VALUES (?, ?, datetime('now'), ?)", (ioc_id, score, version))
    conn.execute("UPDATE iocs SET last_score = ? WHERE id = ?", (score, ioc_id))
    conn.commit()
    conn.close()


def test_rows_say_how_far_the_score_last_moved(db):
    by = {row["ioc"]: row for row in _find()["rows"]}
    assert all(row["change"] is None for row in by.values())        # one snapshot each: nothing to compare
    _snapshot(db["evil.example"], 95)                                # 70 -> 95
    _snapshot(db["198.51.100.5"], 5)                                 # 10 -> 5
    _snapshot(db["203.0.113.10"], 90)                                # 90 -> 90
    by = {row["ioc"]: row for row in _find()["rows"]}
    assert by["evil.example"]["change"] == 25 and by["evil.example"]["score"] == 95
    assert by["198.51.100.5"]["change"] == -5
    assert by["203.0.113.10"]["change"] == 0
    assert by["192.0.2.77"]["change"] is None                        # never scored


def test_min_change_keeps_moves_in_either_direction(db):
    _snapshot(db["evil.example"], 95)                                # +25
    _snapshot(db["203.0.113.10"], 60)                                # -30
    _snapshot(db["198.51.100.5"], 15)                                # +5
    assert sorted(_values(min_change=20)) == ["203.0.113.10", "evil.example"]
    assert _values(min_change=30) == ["203.0.113.10"]
    assert _find(min_change=20)["total"] == 2
    assert _values(min_change=20, type="domain") == ["evil.example"]
    assert client.get("/api/ui/search", params={"min_change": 0}).status_code == 422
    assert client.get("/api/ui/search", params={"min_change": 101}).status_code == 422


def test_a_formula_change_is_not_a_score_move(db):
    ioc_id = _db.add_or_update_ioc("old.example", "domain")
    _snapshot(ioc_id, 20, version=None)                              # written before score v2
    _snapshot(ioc_id, 80, version=2)                                 # first v2 point
    row = next(r for r in _find(q="old.example")["rows"])
    assert row["change"] is None
    assert "old.example" not in _values(min_change=20)
    _snapshot(ioc_id, 50, version=2)
    assert next(r for r in _find(q="old.example")["rows"])["change"] == -30


def test_min_change_can_be_saved_in_a_filter(db):
    r = client.post("/api/ui/filters", json={"name": "big moves", "params": {"min_change": 20, "bogus": 1}})
    assert r.status_code == 200, r.text
    saved = {f["name"]: f["params"] for f in client.get("/api/ui/filters").json()}
    assert saved["big moves"] == {"min_change": 20}


def test_sort_limit_offset(db):
    assert _values(sort="value")[:2] == ["192.0.2.77", "198.51.100.5"]
    page = _find(limit=2, offset=2)
    assert page["total"] == 5
    assert [r["ioc"] for r in page["rows"]] == ["http://evil.example/login.php", "198.51.100.5"]


def test_bad_parameters_are_rejected(db):
    assert client.get("/api/ui/search", params={"verdict": "evil"}).status_code == 422
    assert client.get("/api/ui/search", params={"sort": "random"}).status_code == 422
    assert client.get("/api/ui/search", params={"type": "ip,banana"}).status_code == 422
    assert client.get("/api/ui/search", params={"min_score": 101}).status_code == 422


def test_saved_filters_roundtrip(db):
    assert client.get("/api/ui/filters").json() == []
    saved = client.post("/api/ui/filters", json={
        "name": "hot ips", "params": {"type": "ip", "min_score": 60, "q": "emotet", "junk": "dropped"},
    })
    assert saved.status_code == 200
    assert saved.json() == {"name": "hot ips", "params": {"type": "ip", "min_score": 60, "q": "emotet"}}
    # Same name overwrites.
    client.post("/api/ui/filters", json={"name": "hot ips", "params": {"min_score": 80}})
    client.post("/api/ui/filters", json={"name": "a-first", "params": {"watched": True}})
    listed = client.get("/api/ui/filters").json()
    assert [(f["name"], f["params"]) for f in listed] == [
        ("a-first", {"watched": True}), ("hot ips", {"min_score": 80}),
    ]
    assert client.post("/api/ui/filters", json={"name": "  ", "params": {}}).status_code == 422
    assert client.delete("/api/ui/filters/hot ips").json() == {"removed": 1}
    assert client.delete("/api/ui/filters/hot ips").json() == {"removed": 0}
    assert [f["name"] for f in client.get("/api/ui/filters").json()] == ["a-first"]
