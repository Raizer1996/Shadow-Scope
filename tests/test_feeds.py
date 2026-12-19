"""Offline feeds: abuse.ch dumps kept on this machine (``core.feeds``).

No test here touches the network: the download is replaced by a fake that
returns a file built in memory. ``conftest`` points the store at an empty
temporary file and switches the background refresh off.
"""

from __future__ import annotations

import io
import json
import logging
import zipfile

import pytest

from ioc_tool.core import feeds, http, score
from ioc_tool.modules import threatfox, urlhaus

KEY = "test-auth-key"  # set for the whole suite by conftest

URLHAUS_CSV = (
    "################################################################\n"
    "# abuse.ch URLhaus Database Dump (CSV - recent URLs only)      #\n"
    "################################################################\n"
    "#\n"
    "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
    '"3001","2026-12-18 07:11:06","http://Bad.Example/a.exe","online","2026-12-18 07:11:06",'
    '"malware_download","exe,Mozi","https://urlhaus.abuse.ch/url/3001/","someone"\n'
    '"3002","2026-12-10 01:02:03","http://bad.example/old.bin","offline","None",'
    '"malware_download","None","https://urlhaus.abuse.ch/url/3002/","someone"\n'
    '"3003","2026-12-11 01:02:03","http://203.0.113.7:8080/i","offline","None",'
    '"malware_download","elf","https://urlhaus.abuse.ch/url/3003/","other"\n'
)

THREATFOX_CSV = (
    "################################################################\n"
    "# abuse.ch ThreatFox IOCs: full data dump (CSV)                #\n"
    "################################################################\n"
    "#\n"
    '# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias",'
    '"malware_printable","last_seen_utc","confidence_level","is_compromised","reference","tags",'
    '"anonymous","reporter"\n'
    '"2026-12-01 10:00:00", "9001", "198.51.100.9:443", "ip:port", "botnet_cc", "win.cobalt_strike", '
    '"Agentemis,BEACON", "Cobalt Strike", "2026-12-17 10:00:00", "100", "False", "None", "c2,cs", "0", "rep"\n'
    '"2026-12-02 10:00:00", "9002", "C2.Bad.Example", "domain", "botnet_cc", "win.asyncrat", '
    '"None", "AsyncRAT", "None", "60", "False", "https://ref.example/x", "None", "0", "rep"\n'
    '"2026-12-03 10:00:00", "9003", "http://bad.example/gate.php", "url", "botnet_cc", "win.lumma", '
    '"None", "Lumma Stealer", "None", "75", "False", "None", "None", "0", "rep"\n'
    '"2026-12-04 10:00:00", "9004", "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899", '
    '"sha256_hash", "payload", "win.remcos", "None", "Remcos", "None", "50", "False", "None", "None", "0", "rep"\n'
    '"2026-12-05 10:00:00", "9005", "198.51.100.9:8443", "ip:port", "botnet_cc", "win.sliver", '
    '"None", "Sliver", "None", "40", "False", "None", "None", "0", "rep"\n'
    '"2026-12-05 10:00:00", "9006", "whatever", "envelope_from", "x", "x", "None", "x", "None", "40", '
    '"False", "None", "None", "0", "rep"\n'
)


def _zip(name: str, text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, text)
    return buf.getvalue()


class _Resp:
    def __init__(self, body: bytes = b"", status: int = 200) -> None:
        self.status_code = status
        self._body = body
        self.closed = False

    def iter_content(self, chunk_size: int = 65536):
        for i in range(0, len(self._body), chunk_size):
            yield self._body[i:i + chunk_size]

    def close(self) -> None:
        self.closed = True


@pytest.fixture
def served(monkeypatch):
    """Serve fixture files in place of abuse.ch; records every call made."""
    monkeypatch.setenv("SHADOWSCOPE_FEEDS", "auto")
    calls: list[dict] = []
    bodies = {
        "urlhaus-api.abuse.ch": URLHAUS_CSV.encode(),
        "threatfox-api.abuse.ch": _zip("full.csv", THREATFOX_CSV),
    }

    def fake_get(source_key, address, **kwargs):
        calls.append({"source": source_key, "address": address, **kwargs})
        for host, body in bodies.items():
            if host in address:
                return body if isinstance(body, _Resp) or body is None else _Resp(body)
        return _Resp(b"", 404)

    monkeypatch.setattr(http, "get", fake_get)
    # The small lists have their own tests; here `feeds update` leaves them alone.
    monkeypatch.setattr(feeds, "update_lists", lambda **kwargs: [])
    return {"calls": calls, "bodies": bodies}


# ---------------------------------------------------------------------------
# Reading the files
# ---------------------------------------------------------------------------


def test_urlhaus_rows_are_shaped_like_the_query_api():
    rows = list(feeds.parse_urlhaus(URLHAUS_CSV.splitlines(keepends=True)))
    urls = {value: data for kind, value, data in rows if kind == "url"}
    hosts = {value: data for kind, value, data in rows if kind == "host"}

    live = urls["http://bad.example/a.exe"]          # host lower-cased for the key
    assert live["url"] == "http://Bad.Example/a.exe"   # shown as published
    assert live["url_status"] == "online"
    assert live["date_added"] == "2026-12-18 07:11:06 UTC"
    assert live["tags"] == ["exe", "Mozi"]
    assert live["threat"] == "malware_download"
    assert score.calculate_urlhaus_score(live) == 95

    dead = urls["http://bad.example/old.bin"]
    assert "last_online" not in dead and "tags" not in dead   # "None" cells are dropped
    assert score.calculate_urlhaus_score(dead) == 70

    host = hosts["bad.example"]
    assert host["url_count"] == 2 and host["urls_online"] == 1
    assert host["urls"][0]["url_status"] == "online"           # live ones first
    assert score.calculate_urlhaus_score(host) == 95
    assert score.calculate_urlhaus_score(hosts["203.0.113.7"]) == 70   # offline, recent


def test_urlhaus_without_a_header_line_uses_the_known_columns():
    body = "\n".join(line for line in URLHAUS_CSV.splitlines() if not line.startswith("#"))
    urls = [value for kind, value, _ in feeds.parse_urlhaus(body.splitlines(keepends=True)) if kind == "url"]
    assert "http://bad.example/a.exe" in urls and len(urls) == 3


def test_threatfox_rows_are_filed_by_our_types():
    rows = list(feeds.parse_threatfox(THREATFOX_CSV.splitlines(keepends=True)))
    filed = {(kind, value) for kind, value, _ in rows}
    assert ("ip", "198.51.100.9") in filed                       # port dropped
    assert ("domain", "c2.bad.example") in filed                 # lower-cased
    assert ("url", "http://bad.example/gate.php") in filed
    assert ("hash", "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899") in filed
    assert len(rows) == 5                                        # the envelope_from row is not ours

    cs = next(d for k, v, d in rows if d["id"] == "9001")
    assert cs["ioc"] == "198.51.100.9:443" and cs["ioc_type"] == "ip:port"
    assert cs["malware_printable"] == "Cobalt Strike" and cs["confidence_level"] == 100
    assert cs["tags"] == ["c2", "cs"] and "reference" not in cs
    assert score.calculate_threatfox_score(cs) == 95


def test_threatfox_older_layout_without_is_compromised():
    line = ('"2026-12-01 10:00:00", "1", "old.bad.example", "domain", "botnet_cc", "win.x", "None", "X", '
            '"None", "80", "None", "None", "0", "rep"\n')
    rows = list(feeds.parse_threatfox([line]))
    assert rows[0][:2] == ("domain", "old.bad.example")
    assert rows[0][2]["confidence_level"] == 80 and rows[0][2]["reporter"] == "rep"


# ---------------------------------------------------------------------------
# Update and lookup
# ---------------------------------------------------------------------------


def test_update_stores_both_feeds_and_lookups_read_them(served):
    results = feeds.update_all()
    assert [r["ok"] for r in results] == [True, True]
    assert {r["feed"]: r["rows"] for r in results} == {"urlhaus": 5, "threatfox": 5}

    state = {s["feed"]: s for s in feeds.status()}
    assert state["urlhaus"]["present"] and state["urlhaus"]["fresh"] and state["urlhaus"]["rows"] == 5
    assert state["threatfox"]["file"] == "full.csv.zip"

    hit = feeds.urlhaus_url("HTTP://BAD.example/a.exe/")
    assert hit["url_status"] == "online" and hit["via"] == "feed" and hit["feed_date"]
    assert feeds.urlhaus_url("http://bad.example/A.EXE") is None      # the path keeps its case
    assert feeds.urlhaus_host("Bad.Example.")["url_count"] == 2
    assert feeds.urlhaus_host("203.0.113.7")["url_count"] == 1
    assert feeds.urlhaus_host("clean.example") is None

    ip = feeds.threatfox("198.51.100.9", "ip")
    assert ip["malware_printable"] == "Cobalt Strike"                  # the more confident of two
    assert feeds.threatfox("C2.bad.example", "domain")["confidence_level"] == 60
    assert feeds.threatfox("http://bad.example/gate.php", "url")["malware"] == "win.lumma"
    assert feeds.threatfox("AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899", "hash")
    assert feeds.threatfox("198.51.100.10", "ip") is None


def test_download_asks_the_documented_address_without_redirects(served):
    feeds.update("urlhaus")
    call = served["calls"][0]
    assert call["address"] == f"https://urlhaus-api.abuse.ch/v2/files/exports/{KEY}/recent.csv"
    assert call["allow_redirects"] is False and call["stream"] is True
    assert call["source"] == "abusech_feeds"


def test_a_fresh_copy_is_not_downloaded_again_unless_forced(served):
    feeds.update("urlhaus")
    again = feeds.update("urlhaus")
    assert again == {"feed": "urlhaus", "ok": True, "rows": 5, "skipped": "fresh"}
    assert len(served["calls"]) == 1
    assert feeds.update("urlhaus", force=True)["ok"] is True
    assert len(served["calls"]) == 2


def test_file_name_can_be_changed_but_only_to_a_plain_name(served, monkeypatch):
    monkeypatch.setenv("URLHAUS_FEED_FILE", "full.csv")
    feeds.update("urlhaus")
    assert served["calls"][-1]["address"].endswith(f"/{KEY}/full.csv")
    monkeypatch.setenv("URLHAUS_FEED_FILE", "../../other/thing")
    feeds.update("urlhaus", force=True)
    assert served["calls"][-1]["address"].endswith(f"/{KEY}/recent.csv")


# ---------------------------------------------------------------------------
# The download address is a secret
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("answer, expected", [
    (_Resp(b"", 403), "HTTP 403"),
    (_Resp(b"", 500), "HTTP 500"),
])
def test_failed_download_reports_a_reason_without_the_key(served, answer, expected):
    served["bodies"]["urlhaus-api.abuse.ch"] = answer
    result = feeds.update("urlhaus")
    assert result["ok"] is False and result["reason"] == expected
    assert KEY not in json.dumps(result) and "abuse.ch" not in json.dumps(result)
    assert answer.closed


def test_no_answer_reports_the_wrappers_reason(served, monkeypatch):
    def no_answer(source_key, address, **kwargs):
        http.mark_failure(source_key, "timeout")
        return None

    monkeypatch.setattr(http, "get", no_answer)
    result = feeds.update("threatfox")
    assert result["ok"] is False and result["reason"] == "timeout"


def test_an_exception_never_carries_the_address_out(served, monkeypatch):
    def boom(source_key, address, **kwargs):
        raise RuntimeError(f"could not reach {address}")

    monkeypatch.setattr(http, "get", boom)
    result = feeds.update("urlhaus")
    assert result["ok"] is False and result["reason"] == "request failed (RuntimeError)"
    assert KEY not in json.dumps(result)


def test_debug_log_lines_with_the_key_are_dropped_during_the_download(served, monkeypatch):
    seen: list[str] = []

    class Catch(logging.Handler):
        def emit(self, record):
            seen.append(record.getMessage())

    pool_log = logging.getLogger("urllib3.connectionpool")
    handler = Catch(level=logging.DEBUG)
    pool_log.addHandler(handler)
    old_level = pool_log.level
    pool_log.setLevel(logging.DEBUG)

    def chatty(source_key, address, **kwargs):
        path = address.split("abuse.ch", 1)[1]
        pool_log.debug('https://host:443 "GET %s HTTP/1.1" 200 None', path)
        pool_log.debug("Starting new HTTPS connection (1): host:443")
        return _Resp(URLHAUS_CSV.encode())

    monkeypatch.setattr(http, "get", chatty)
    try:
        assert feeds.update("urlhaus")["ok"] is True
        pool_log.debug("after the download %s", KEY)      # the filter is gone again
    finally:
        pool_log.removeHandler(handler)
        pool_log.setLevel(old_level)
    assert seen == ["Starting new HTTPS connection (1): host:443", f"after the download {KEY}"]


def test_a_key_that_cannot_sit_in_an_address_is_refused_before_any_request(served, monkeypatch):
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "abc/../def?x=1")
    result = feeds.update("urlhaus")
    assert result["ok"] is False and "ABUSECH_AUTH_KEY" in result["reason"]
    assert "abc/" not in result["reason"] and served["calls"] == []


def test_no_key_means_no_request(served, monkeypatch):
    monkeypatch.delenv("ABUSECH_AUTH_KEY")
    result = feeds.update("urlhaus")
    assert result == {"feed": "urlhaus", "ok": False, "rows": 0, "reason": "no ABUSECH_AUTH_KEY set"}
    assert served["calls"] == []


def test_the_store_never_holds_the_key(served):
    feeds.update_all()
    with open(feeds.DB_FILE, "rb") as handle:
        assert KEY.encode() not in handle.read()


# ---------------------------------------------------------------------------
# A bad update keeps the copy that was there
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("body", [
    b"<html>maintenance</html>",
    b"",
    b"# only comments\n# here\n",
])
def test_a_file_with_no_usable_row_keeps_the_previous_copy(served, body):
    feeds.update("urlhaus")
    served["bodies"]["urlhaus-api.abuse.ch"] = body
    result = feeds.update("urlhaus", force=True)
    assert result["ok"] is False and "previous copy is kept" in result["reason"]
    assert result["rows"] == 5
    assert feeds.urlhaus_url("http://bad.example/a.exe") is not None


def test_a_broken_archive_keeps_the_previous_copy(served):
    feeds.update("threatfox")
    served["bodies"]["threatfox-api.abuse.ch"] = b"PK\x03\x04 not really a zip"
    result = feeds.update("threatfox", force=True)
    assert result["ok"] is False and "previous copy is kept" in result["reason"]
    assert feeds.threatfox("198.51.100.9", "ip") is not None


def test_an_archive_with_more_than_one_file_is_refused(served):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("full.csv", THREATFOX_CSV)
        archive.writestr("extra.txt", "x")
    served["bodies"]["threatfox-api.abuse.ch"] = buf.getvalue()
    result = feeds.update("threatfox")
    assert result["ok"] is False and "exactly one file" in result["reason"]


def test_an_oversized_download_is_refused(served, monkeypatch):
    monkeypatch.setattr(feeds, "_MAX_BYTES", 100)
    result = feeds.update("urlhaus")
    assert result["ok"] is False and result["reason"] == "file larger than the size limit"


def test_only_one_update_of_a_feed_at_a_time(served):
    feed = feeds.FEEDS["urlhaus"]
    assert feeds._take_lock(feed) is True
    try:
        result = feeds.update("urlhaus")
        assert result["ok"] is False and result["reason"] == "another update is running"
        assert served["calls"] == []
    finally:
        feeds._drop_lock(feed)
    assert feeds.update("urlhaus")["ok"] is True


def test_update_replaces_the_rows_of_its_own_feed_only(served):
    feeds.update_all()
    served["bodies"]["urlhaus-api.abuse.ch"] = (
        b'"4001","2026-12-19 00:00:00","http://new.example/x","online","None","malware_download","None","l","r"\n'
    )
    assert feeds.update("urlhaus", force=True)["rows"] == 2      # one URL, one host
    assert feeds.urlhaus_url("http://bad.example/a.exe") is None
    assert feeds.urlhaus_url("http://new.example/x") is not None
    assert feeds.threatfox("198.51.100.9", "ip") is not None       # ThreatFox untouched


# ---------------------------------------------------------------------------
# Switches
# ---------------------------------------------------------------------------


def test_off_ignores_the_feeds_altogether(served, monkeypatch):
    feeds.update_all()
    monkeypatch.setenv("SHADOWSCOPE_FEEDS", "off")
    assert feeds.urlhaus_url("http://bad.example/a.exe") is None
    assert feeds.threatfox("198.51.100.9", "ip") is None
    assert feeds.update("urlhaus", force=True)["ok"] is False
    assert feeds.start_background_refresh() is False


def test_background_refresh_only_in_auto_mode_with_a_key(monkeypatch):
    assert feeds.mode() == "manual"                      # what conftest sets for every test
    assert feeds.start_background_refresh() is False
    monkeypatch.setenv("SHADOWSCOPE_FEEDS", "auto")
    monkeypatch.delenv("ABUSECH_AUTH_KEY")
    assert feeds.start_background_refresh() is False
    monkeypatch.setenv("SHADOWSCOPE_FEEDS", "nonsense")
    assert feeds.mode() == "auto"


def test_lookups_with_no_store_find_nothing():
    assert feeds.urlhaus_url("http://bad.example/a.exe") is None
    assert feeds.threatfox("198.51.100.9", "ip") is None
    assert [s["present"] for s in feeds.status()] == [False, False]


# ---------------------------------------------------------------------------
# The two sources fall back to the feed when their API does not answer
# ---------------------------------------------------------------------------


class _Api:
    def __init__(self, status: int, payload: dict | None = None) -> None:
        self.status_code = status
        self._payload = payload

    def json(self):
        if self._payload is None:
            raise ValueError("not json")
        return self._payload


@pytest.mark.parametrize("answer", [None, _Api(401), _Api(500), _Api(200, None)])
def test_urlhaus_reads_the_feed_when_the_api_does_not_answer(served, monkeypatch, answer):
    feeds.update("urlhaus")
    monkeypatch.setattr(http, "post", lambda *a, **k: answer)
    hit = urlhaus.enrich_url("http://bad.example/a.exe")
    assert hit["via"] == "feed" and score.calculate_urlhaus_score(hit) == 95
    assert urlhaus.enrich_host("bad.example")["url_count"] == 2
    assert urlhaus.enrich_url("http://clean.example/") is None


def test_urlhaus_without_a_key_reads_the_feed_and_sends_nothing(served, monkeypatch):
    feeds.update("urlhaus")
    monkeypatch.delenv("ABUSECH_AUTH_KEY")
    monkeypatch.setattr(http, "post", lambda *a, **k: pytest.fail("no request without a key"))
    assert urlhaus.enrich_url("http://bad.example/a.exe")["via"] == "feed"


def test_urlhaus_api_answer_wins_over_the_feed(served, monkeypatch):
    feeds.update("urlhaus")
    monkeypatch.setattr(http, "post", lambda *a, **k: _Api(200, {"query_status": "no_results"}))
    assert urlhaus.enrich_url("http://bad.example/a.exe") is None     # the API said no: believed
    monkeypatch.setattr(http, "post", lambda *a, **k: _Api(200, {"query_status": "ok", "url_status": "offline"}))
    assert "via" not in urlhaus.enrich_url("http://bad.example/a.exe")


def test_threatfox_reads_the_feed_when_the_api_does_not_answer(served, monkeypatch):
    feeds.update("threatfox")
    monkeypatch.setattr(http, "post", lambda *a, **k: None)
    hit = threatfox.enrich("198.51.100.9", "ip")
    assert hit["via"] == "feed" and hit["malware_printable"] == "Cobalt Strike"
    assert score.calculate_threatfox_score(hit) == 95
    assert threatfox.enrich("198.51.100.9")["via"] == "feed"          # the type is worked out
    assert threatfox.enrich("C2.bad.example")["malware_printable"] == "AsyncRAT"
    assert threatfox.enrich("192.0.2.1", "ip") is None


def test_threatfox_api_answer_wins_over_the_feed(served, monkeypatch):
    feeds.update("threatfox")
    monkeypatch.setattr(http, "post", lambda *a, **k: _Api(200, {"query_status": "no_result"}))
    assert threatfox.enrich("198.51.100.9", "ip") is None


# ---------------------------------------------------------------------------
# Where the state is shown
# ---------------------------------------------------------------------------


def test_cli_status_and_update(served, capsys):
    from ioc_tool.ui import cli

    parser = cli.build_parser()
    cli.handle_feeds(parser.parse_args(["feeds", "update", "--json"]))
    out = json.loads(capsys.readouterr().out)
    assert [r["ok"] for r in out["results"]] == [True, True]
    assert KEY not in json.dumps(out)

    cli.handle_feeds(parser.parse_args(["feeds", "status", "--json"]))
    out = json.loads(capsys.readouterr().out)
    assert out["mode"] == "auto" and out["auth_key_set"] is True
    assert {f["feed"]: f["rows"] for f in out["feeds"]} == {"urlhaus": 5, "threatfox": 5}

    cli.handle_feeds(parser.parse_args(["feeds"]))                  # bare `feeds` = status table
    assert "URLhaus" in capsys.readouterr().out


def test_cli_update_fails_loudly_without_showing_the_key(served, capsys):
    from ioc_tool.ui import cli

    served["bodies"]["urlhaus-api.abuse.ch"] = _Resp(b"", 403)
    with pytest.raises(SystemExit) as stop:
        cli.handle_feeds(cli.build_parser().parse_args(["feeds", "update", "urlhaus"]))
    assert stop.value.code == 1
    captured = capsys.readouterr()
    assert "HTTP 403" in captured.err
    assert KEY not in captured.out + captured.err

    with pytest.raises(SystemExit) as stop:
        cli.handle_feeds(cli.build_parser().parse_args(["feeds", "update", "nosuch"]))
    assert stop.value.code == 2


def test_api_sources_reports_the_feeds(served):
    from fastapi.testclient import TestClient

    from ioc_tool.web.api import app

    feeds.update("urlhaus")
    body = TestClient(app).get("/api/ui/sources").json()
    assert body["feeds"]["mode"] == "auto"
    state = {f["feed"]: f for f in body["feeds"]["items"]}
    assert state["urlhaus"]["present"] is True and state["threatfox"]["present"] is False
    assert KEY not in json.dumps(body)


# ---------------------------------------------------------------------------
# The small lists: one command prepares all local data
# ---------------------------------------------------------------------------


@pytest.fixture
def small_lists(monkeypatch, tmp_path):
    from ioc_tool.modules import feodo, kev, sslbl, tor

    calls: list[str] = []
    for module, name in ((feodo, "feodo"), (sslbl, "sslbl"), (tor, "tor"), (kev, "kev")):
        monkeypatch.setattr(module, "CACHE_FILE", str(tmp_path / f"{name}.dat"))

    def writer(module, name, ok=True):
        def refresh():
            calls.append(name)
            if ok:
                with open(module.CACHE_FILE, "w") as handle:
                    handle.write("[]")
            return {"x": 1} if ok and name == "kev" else (ok or None)
        return refresh

    monkeypatch.setattr(feodo, "refresh_blocklist", writer(feodo, "feodo"))
    monkeypatch.setattr(sslbl, "refresh_blocklist", writer(sslbl, "sslbl"))
    monkeypatch.setattr(tor, "update_tor_list", writer(tor, "tor", ok=False))
    monkeypatch.setattr(kev, "_download_catalog", writer(kev, "kev"))
    return calls


def test_update_lists_fetches_what_is_missing_and_skips_what_is_fresh(small_lists):
    assert [row["present"] for row in feeds.lists_status()] == [False, False, False, False]
    first = feeds.update_lists()
    assert first == [
        {"list": "feodo", "ok": True}, {"list": "sslbl", "ok": True},
        {"list": "tor", "ok": False, "reason": "download failed"}, {"list": "kev", "ok": True},
    ]
    state = {row["list"]: row for row in feeds.lists_status()}
    assert state["feodo"]["present"] and state["feodo"]["fresh"] and state["feodo"]["age_hours"] == 0.0
    assert not state["tor"]["present"] and state["tor"]["age_hours"] is None

    small_lists.clear()
    second = feeds.update_lists()
    assert small_lists == ["tor"]                                  # only the one still missing
    assert second[0] == {"list": "feodo", "ok": True, "skipped": "fresh"}
    small_lists.clear()
    feeds.update_lists(force=True)
    assert small_lists == ["feodo", "sslbl", "tor", "kev"]


def test_cli_update_covers_the_lists_unless_a_feed_is_named(small_lists, monkeypatch, capsys):
    from ioc_tool.ui import cli

    monkeypatch.setenv("SHADOWSCOPE_FEEDS", "auto")
    monkeypatch.setattr(http, "get", lambda key, address, **kw: _Resp(URLHAUS_CSV.encode()))
    with pytest.raises(SystemExit) as stop:                        # the Tor list fails here
        cli.handle_feeds(cli.build_parser().parse_args(["feeds", "update", "--json"]))
    assert stop.value.code == 1
    out = json.loads(capsys.readouterr().out)
    assert [row["list"] for row in out["lists"]] == ["feodo", "sslbl", "tor", "kev"]
    assert {row["list"]: row["present"] for row in out["lists_state"]}["kev"] is True

    small_lists.clear()
    cli.handle_feeds(cli.build_parser().parse_args(["feeds", "update", "urlhaus", "--force", "--json"]))
    assert small_lists == [] and json.loads(capsys.readouterr().out)["lists"] == []

    cli.handle_feeds(cli.build_parser().parse_args(["feeds", "status"]))
    table = capsys.readouterr().out
    assert "CISA KEV" in table and "Tor exits" in table
