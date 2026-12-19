"""Delete one indicator and everything stored about it (DB, CLI, API)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from ioc_tool.core import database as _db
from ioc_tool.core import search, userlists
from ioc_tool.ui import cli
from ioc_tool.web import api

client = TestClient(api.app)

GONE = "203.0.113.70"
KEPT = "evil.example"


@pytest.fixture
def db(monkeypatch, tmp_path):
    monkeypatch.delenv("SHADOWSCOPE_API_TOKEN", raising=False)
    monkeypatch.setattr(_db, "DB_PATH", str(tmp_path / "ioc.db"))
    _db.init_db()
    ids = {}
    for value, kind, score in ((GONE, "ip", 90), (KEPT, "domain", 30)):
        ioc_id = ids[value] = _db.add_or_update_ioc(value, kind)
        _db.update_last_score(ioc_id, score, 2)
        _db.add_enrichment(ioc_id, "ThreatFox", {"malware": "Emotet", "tags": ["c2"]}, score)
        _db.add_enrichment(ioc_id, "OTX", {"pulses": 3}, 20)
        _db.set_verdict(ioc_id, "malicious", "seen on the firewall")
        _db.add_note(ioc_id, "blocked on fw")
        _db.set_ioc_case(value, "incident-7")
        _db.watch_add(ioc_id, 15)
    userlists.add("block", GONE, "manual")
    return ids


def _rows(table: str, ioc_id: int) -> int:
    conn = _db.get_db_connection()
    try:
        return int(conn.execute(f"SELECT COUNT(*) FROM {table} WHERE ioc_id = ?", (ioc_id,)).fetchone()[0])
    finally:
        conn.close()


def test_delete_removes_every_row_of_that_indicator_only(db):
    holds = _db.ioc_footprint(db[GONE])
    assert holds["enrichments"] == 2 and holds["notes"] == 1 and holds["watch"] == 1
    assert holds["tags"] >= 1 and holds["history"] >= 1 and holds["fields"] >= 1

    assert _db.delete_ioc(GONE) == holds
    assert _db.get_ioc_id(GONE) is None
    for table in ("enrichments", "enrichment_fields", "ioc_notes", "ioc_tags", "score_history", "watchlist"):
        assert _rows(table, db[GONE]) == 0, table
        assert _rows(table, db[KEPT]) >= 1, table
    assert _db.get_verdict(db[KEPT])["verdict"] == "malicious"
    assert [r["ioc"] for r in search.search("emotet")["rows"]] == [KEPT]
    assert [r["value"] for r in _db.list_iocs_for_case("incident-7")] == [KEPT]
    # A rule about a pattern is not a record of the indicator: it stays.
    assert userlists.block_hit(GONE, "ip") is not None

    assert _db.delete_ioc(GONE) is None                    # already gone
    assert _db.delete_ioc("198.51.100.1") is None


def test_a_deleted_indicator_starts_clean_when_seen_again(db):
    _db.delete_ioc(GONE)
    again = _db.add_or_update_ioc(GONE, "ip")
    assert _db.get_verdict(again) is None and _db.list_notes(again) == []
    assert _db.get_all_enrichments(again) == [] and _db.watch_get(again) is None


def test_api_delete(db):
    r = client.delete("/api/ui/ioc", params={"ioc": "203[.]0[.]113[.]70"})
    assert r.status_code == 200
    body = r.json()
    assert body["ioc"] == GONE and body["deleted"] is True and body["removed"]["enrichments"] == 2
    assert _db.get_ioc_id(GONE) is None and _db.get_ioc_id(KEPT) is not None
    assert client.delete("/api/ui/ioc", params={"ioc": GONE}).status_code == 404
    assert client.delete("/api/ui/ioc").status_code == 422


def test_api_delete_needs_the_token_when_one_is_set(db, monkeypatch):
    monkeypatch.setenv("SHADOWSCOPE_API_TOKEN", "t-123")
    assert client.delete("/api/ui/ioc", params={"ioc": GONE}).status_code in (401, 403)
    assert _db.get_ioc_id(GONE) is not None


def _run(*argv: str) -> None:
    cli.handle_cache(cli.build_parser().parse_args(["cache", "delete", *argv]))


def test_cli_delete_asks_first(db, monkeypatch, capsys):
    monkeypatch.setattr(cli.Prompt, "ask", lambda *a, **k: "n")
    _run("203[.]0[.]113[.]70")
    out = " ".join(capsys.readouterr().out.split())
    assert "About to delete" in out and "2 enrichments" in out and "nothing deleted" in out
    assert _db.get_ioc_id(GONE) is not None

    monkeypatch.setattr(cli.Prompt, "ask", lambda *a, **k: "y")
    _run(GONE)
    assert "Deleted" in capsys.readouterr().out and _db.get_ioc_id(GONE) is None


def test_cli_delete_yes_and_unknown(db, monkeypatch, capsys):
    monkeypatch.setattr(cli.Prompt, "ask", lambda *a, **k: pytest.fail("--yes must not prompt"))
    _run(KEPT, "--yes")
    assert _db.get_ioc_id(KEPT) is None and _db.get_ioc_id(GONE) is not None
    with pytest.raises(SystemExit) as stop:
        _run("198.51.100.1", "--yes")
    assert stop.value.code == 1
