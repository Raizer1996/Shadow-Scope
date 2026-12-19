"""SSLBL: the certificate list is CSV; it is parsed and kept locally as JSON."""

from __future__ import annotations

import json

from ioc_tool.modules import sslbl

SHA1_A = "aa" * 20
SHA1_B = "bb" * 20

CSV = f"""################################################################
# abuse.ch SSLBL SSL Certificate Blacklist (SHA1 Fingerprints) #
# Last updated: 2026-12-02 10:33:06 UTC                        #
################################################################
#
# Listingdate,SHA1,Listingreason
2026-12-01 08:00:00,{SHA1_A},AsyncRAT C&C
2026-11-30 07:00:00,{SHA1_B.upper()},"Dridex C&C, v2"
not a row
2026-11-29 06:00:00,tooshort,Vidar C&C
# END (2) entries
"""


class _Resp:
    def __init__(self, code, text=""):
        self.status_code = code
        self.text = text


def _serve(monkeypatch, tmp_path, response):
    cache = tmp_path / "sslbl_blacklist.json"
    asked = []

    def get(source, url, **kwargs):
        asked.append((source, url))
        return response

    monkeypatch.setattr(sslbl, "CACHE_FILE", str(cache))
    monkeypatch.setattr(sslbl.http, "get", get)
    return cache, asked


def test_parse_csv_keeps_rows_and_skips_comments_and_junk():
    rows = sslbl.parse_csv(CSV)
    assert rows == [
        {"Listingdate": "2026-12-01 08:00:00", "SHA1": SHA1_A, "Listingreason": "AsyncRAT C&C"},
        {"Listingdate": "2026-11-30 07:00:00", "SHA1": SHA1_B, "Listingreason": "Dridex C&C, v2"},
    ]
    assert sslbl.parse_csv("") == []
    assert sslbl.parse_csv("<!DOCTYPE HTML><html><body>404 Not Found</body></html>") == []


def test_refresh_asks_for_the_csv_and_stores_json(monkeypatch, tmp_path):
    cache, asked = _serve(monkeypatch, tmp_path, _Resp(200, CSV))
    assert sslbl.refresh_blocklist() is True
    assert asked == [("sslbl", sslbl.FEED_URL)] and sslbl.FEED_URL.endswith("/sslblacklist.csv")
    stored = json.loads(cache.read_text(encoding="utf-8"))
    assert [row["SHA1"] for row in stored] == [SHA1_A, SHA1_B]
    assert not (tmp_path / "sslbl_blacklist.json.tmp").exists()


def test_a_downloaded_list_answers_a_lookup(monkeypatch, tmp_path):
    _serve(monkeypatch, tmp_path, _Resp(200, CSV))
    hit = sslbl.enrich_hash(SHA1_B.upper())  # no local copy yet: it is fetched first
    assert hit == {
        "sha1": SHA1_B, "listing_date": "2026-11-30 07:00:00", "malware": "Dridex C&C, v2",
        "dst_ip": None, "dst_port": None,
    }
    assert sslbl.enrich_hash("cc" * 20) is None


def test_a_bad_answer_keeps_the_old_list(monkeypatch, tmp_path):
    old = [{"Listingdate": "2026-01-01", "SHA1": SHA1_A, "Listingreason": "kept"}]
    for response in (_Resp(404, "<html>404</html>"), _Resp(200, "<html>maintenance</html>"), _Resp(200, ""), None):
        cache, _ = _serve(monkeypatch, tmp_path, response)
        cache.write_text(json.dumps(old), encoding="utf-8")
        assert sslbl.refresh_blocklist() is False
        assert json.loads(cache.read_text(encoding="utf-8")) == old
