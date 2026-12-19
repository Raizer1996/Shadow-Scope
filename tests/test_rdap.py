"""RDAP: registration data over HTTPS from the registry, WHOIS as the fallback."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from ioc_tool.core import enrich
from ioc_tool.modules import rdap, whois_mod

BASE = "https://rdap.registry.example/v1/"
BOOTSTRAP = {
    "version": "1.0",
    "services": [
        [["example", "test"], ["http://rdap.registry.example/v1/", BASE]],
        [["invalid"], ["https://rdap.other.example/"]],
        ["broken"],
    ],
}
ANSWER = {
    "objectClassName": "domain",
    "ldhName": "SHOP.EXAMPLE",
    "status": ["client transfer prohibited"],
    "events": [
        {"eventAction": "registration", "eventDate": "2019-03-04T05:06:07Z"},
        {"eventAction": "expiration", "eventDate": "2027-03-04T05:06:07.1234567+02:00"},
        {"eventAction": "last changed", "eventDate": "2026-02-01T00:00:00Z"},
        {"eventAction": "last update of RDAP database", "eventDate": "2026-12-19T00:00:00Z"},
    ],
    "entities": [
        {"roles": ["registrar"], "publicIds": [{"type": "IANA Registrar ID", "identifier": "9999"}],
         "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar Ltd"]]],
         "entities": [{"roles": ["abuse"]}]},
        {"roles": ["registrant"],
         "vcardArray": ["vcard", [["fn", {}, "text", "REDACTED FOR PRIVACY"], ["org", {}, "text", "Shop Co"],
                                  ["adr", {"cc": "NL"}, "text", ["", "", "", "", "", "", ""]]]]},
    ],
    "nameservers": [{"ldhName": "NS1.HOST.EXAMPLE"}, {"ldhName": "ns2.host.example."}],
    "secureDNS": {"delegationSigned": False},
}


class _Resp:
    def __init__(self, code, payload=None):
        self.status_code = code
        self._payload = payload

    def json(self):
        if self._payload is None:
            raise ValueError("not json")
        return self._payload


@pytest.fixture
def registry(monkeypatch):
    """RDAP knows one registry; every request is recorded and answered from ``answers``."""
    monkeypatch.setattr(rdap, "_servers_for", lambda name: [BASE])
    monkeypatch.delenv("SHADOWSCOPE_RDAP", raising=False)
    asked: list[str] = []
    answers: dict[str, _Resp | None] = {}

    def get(source_key, url, **kwargs):
        assert source_key == "rdap" and kwargs["headers"]["Accept"].startswith("application/rdap+json")
        asked.append(url)
        return answers.get(url, _Resp(404))

    monkeypatch.setattr(rdap.http, "get", get)
    return asked, answers


def test_dates_become_naive_utc_text():
    assert rdap._iso("2019-03-04T05:06:07Z") == "2019-03-04T05:06:07"
    assert rdap._iso("2027-03-04T05:06:07.1234567+02:00") == "2027-03-04T03:06:07"
    assert rdap._iso("2020-01-01T00:00:00.5Z") == "2020-01-01T00:00:00"
    assert rdap._iso("2020-01-01") == "2020-01-01T00:00:00"
    assert rdap._iso("soon") is None and rdap._iso("") is None and rdap._iso(None) is None


def test_record_has_the_whois_keys():
    record = rdap.to_record(ANSWER, BASE)
    assert record == {
        "source": "rdap", "rdap_server": "rdap.registry.example", "domain_name": "shop.example",
        "creation_date": "2019-03-04T05:06:07", "expiration_date": "2027-03-04T03:06:07",
        "updated_date": "2026-02-01T00:00:00",
        "registrar": "Example Registrar Ltd", "registrar_iana_id": "9999",
        "org": "Shop Co", "country": "NL",                               # the redacted name is left out
        "name_servers": ["ns1.host.example", "ns2.host.example"],
        "status": ["client transfer prohibited"], "dnssec": "unsigned",
    }
    assert rdap.to_record({"events": "odd", "entities": [None, {"roles": None, "vcardArray": "x"}]}) == {"source": "rdap"}


def test_lookup_asks_the_registry_for_the_registrable_name(registry):
    asked, answers = registry
    answers[BASE + "domain/shop.example"] = _Resp(200, ANSWER)
    record = rdap.lookup_domain("Mail.Cdn.Shop.Example.")
    assert asked == [BASE + "domain/shop.example"]
    assert record["registrar"] == "Example Registrar Ltd" and record["creation_date"] == "2019-03-04T05:06:07"


def test_lookup_tells_no_such_name_from_no_answer(registry, monkeypatch):
    asked, answers = registry
    assert rdap.lookup_domain("unregistered.example") is None                 # 404 from the registry
    for bad in (_Resp(500), _Resp(200, None), _Resp(200, {"errorCode": 400}), None):
        answers[BASE + "domain/down.example"] = bad
        assert rdap.lookup_domain("down.example") is rdap.NO_SERVER

    asked.clear()
    monkeypatch.setattr(rdap, "_servers_for", lambda name: [])
    assert rdap.lookup_domain("shop.nordap") is rdap.NO_SERVER and asked == []    # TLD without RDAP
    monkeypatch.setattr(rdap, "_servers_for", lambda name: [BASE])
    monkeypatch.setenv("SHADOWSCOPE_RDAP", "off")
    assert rdap.lookup_domain("shop.example") is rdap.NO_SERVER and asked == []
    monkeypatch.delenv("SHADOWSCOPE_RDAP")
    assert rdap.lookup_domain("localhost") is rdap.NO_SERVER and asked == []

    def boom(*args, **kwargs):
        raise RuntimeError("anything")

    monkeypatch.setattr(rdap.http, "get", boom)
    assert rdap.lookup_domain("shop.example") is rdap.NO_SERVER                    # never raises


def test_bootstrap_table_is_downloaded_once_and_kept(monkeypatch, _no_rdap):
    servers_for = _no_rdap                                                      # the real function
    downloads: list[str] = []
    page: list[_Resp | None] = [_Resp(200, BOOTSTRAP)]

    def get(source_key, url, **kwargs):
        downloads.append(url)
        return page[0]

    monkeypatch.setattr(rdap.http, "get", get)
    assert servers_for("shop.example") == [BASE, "http://rdap.registry.example/v1/"]      # https first
    assert servers_for("x.TEST") and servers_for("a.invalid") == ["https://rdap.other.example/"]
    assert servers_for("shop.nordap") == [] and servers_for("x.broken") == []
    assert downloads == [rdap.BOOTSTRAP_URL]                                     # one download, then memory
    assert json.loads(Path(rdap.BOOTSTRAP_FILE).read_text(encoding="utf-8"))["version"] == "1.0"

    monkeypatch.setattr(rdap, "_services", None)                                 # a new process
    assert servers_for("shop.example")[0] == BASE and len(downloads) == 1        # read from the file

    old = time.time() - 30 * 86400
    os.utime(rdap.BOOTSTRAP_FILE, (old, old))
    monkeypatch.setattr(rdap, "_services", None)
    page[0] = None                                                               # IANA does not answer
    assert servers_for("shop.example")[0] == BASE and len(downloads) == 2        # the stale copy still serves

    os.remove(rdap.BOOTSTRAP_FILE)
    monkeypatch.setattr(rdap, "_services", None)
    page[0] = _Resp(200, {"services": "odd"})
    assert servers_for("shop.example") == [] and not os.path.exists(rdap.BOOTSTRAP_FILE)


def test_whois_module_uses_rdap_first_and_whois_as_fallback(monkeypatch):
    with patch("ioc_tool.modules.whois_mod.whois.whois") as port43:
        monkeypatch.setattr(rdap, "lookup_domain", lambda domain: {"source": "rdap", "creation_date": "2019-03-04T05:06:07"})
        assert whois_mod.get_whois_data("shop.example")["source"] == "rdap"
        monkeypatch.setattr(rdap, "lookup_domain", lambda domain: None)
        assert whois_mod.get_whois_data("unregistered.example") is None
        assert port43.call_count == 0                                            # the registry answered both times

        port43.return_value = {"registrar": "Port 43 Registrar"}
        monkeypatch.setattr(rdap, "lookup_domain", lambda domain: rdap.NO_SERVER)
        assert whois_mod.get_whois_data("shop.nordap") == {"registrar": "Port 43 Registrar"}
        assert port43.call_count == 1


def test_rdap_record_scores_and_stores_like_a_whois_record():
    stored, score = enrich._whois_post_process(rdap.to_record(ANSWER, BASE))
    assert score == 10                                                           # registered in 2019
    assert json.loads(json.dumps(stored))["creation_date"] == "2019-03-04T05:06:07"
    young = dict(ANSWER, events=[{"eventAction": "registration", "eventDate": time.strftime("%Y-%m-%dT00:00:00Z", time.gmtime(time.time() - 3 * 86400))}])
    assert enrich._whois_post_process(rdap.to_record(young))[1] == 90
