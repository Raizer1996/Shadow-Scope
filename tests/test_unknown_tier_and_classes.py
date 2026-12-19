"""Unknown tier and class labels (2026-12 usage review).

* "Zero opinions is not Safe": an indicator no reputation source has a
  record of used to read ``8 Safe``.
* "What it is" apart from "how bad": a Tor exit was labelled "CDN-fronted"
  by a word search over raw payloads.
"""

from __future__ import annotations

import pytest

from ioc_tool.core import classify, enrich, output, report, score, search, timeline
from ioc_tool.web import api

# ------------------------------------------------------------------ the tier


@pytest.mark.parametrize(
    ("value", "opinions", "expected"),
    [
        (0, 0, "Unknown"),
        (19, 0, "Unknown"),
        (20, 0, "Low"),              # its own structure is evidence: tier stands
        (65, 0, "High"),
        (0, 1, "Safe"),
        (19, 3, "Safe"),
        (0, None, "Safe"),           # a bare number: plain mapping, as before
        (85, None, "Critical"),
        (None, 0, "Unknown"),
        (None, None, "Safe"),
        ("junk", 2, "Safe"),
    ],
)
def test_risk_tier(value, opinions, expected):
    assert score.risk_tier(value, opinions) == expected


def _m(score_value=0, **data):
    return {"score": score_value, "data": data}


def test_count_opinions_ignores_structure_registration_and_context():
    descriptive = {name: _m() for name in score.DESCRIPTIVE_MODULES}
    assert score.count_opinions(descriptive) == 0
    assert score.count_opinions({**descriptive, "VirusTotal": _m(), "OTX": _m(), "Blocklist": _m(100)}) == 3
    assert score.count_opinions({"Host": _m(0, opinions=0)}) == 0
    assert score.count_opinions({"Host": _m(0, opinions=2)}) == 1
    assert score.count_opinions({"Host": _m(0), "URL": _m(16)}) == 0
    assert score.count_opinions({"Host": {"score": 0, "data": "x"}, "TOR": "x"}) == 0
    assert score.count_opinions(None) == 0 and score.count_opinions([]) == 0


def test_result_tier():
    assert score.result_tier({"final_score": 5, "opinions": 0}) == "Unknown"
    assert score.result_tier({"final_score": 5, "opinions": 2}) == "Safe"
    assert score.result_tier({"final_score": 5, "modules": {"WHOIS": _m(10)}}) == "Unknown"
    assert score.result_tier({"final_score": 5, "modules": {"VirusTotal": _m()}}) == "Safe"
    # Deliberately not looked up: trusted, not unknown.
    assert score.result_tier({"final_score": 0, "allowlisted": True, "modules": {"Allowlist": _m()}}) == "Safe"
    assert score.result_tier({"final_score": 0}) == "Safe"          # nothing to count from
    assert score.result_tier({"final_score": 0, "opinions": True, "modules": {}}) == "Unknown"
    assert score.result_tier(None) == "Safe"


# ------------------------------------------------------------- orchestrator


@pytest.fixture
def db(monkeypatch, tmp_path):
    from ioc_tool.core import database as _db

    monkeypatch.setattr(_db, "DB_PATH", str(tmp_path / "ioc.db"))
    _db.init_db()
    for name in ("ALLOWLIST_DOMAINS", "ALLOWLIST_CIDRS", "URL_HOST_FLOOR", "WATCHLIST_DOMAINS"):
        monkeypatch.delenv(name, raising=False)
    return _db


def _plan(monkeypatch, per_type):
    """Replace the source fan-out: ``{ioc_type: [(source, score[, data]), ...]}``."""

    def build(value, ioc_type, ioc_id):
        async def one(name, src_score, data):
            return (name, data, src_score, name not in enrich._CONTEXT_MODULES)

        tasks = []
        for item in per_type.get(ioc_type, []):
            name, src_score = item[0], item[1]
            data = item[2] if len(item) > 2 else {"stub": True}
            tasks.append((name, one(name, src_score, data)))
        return tasks, {name for name, _ in tasks}

    monkeypatch.setattr(enrich, "_build_enrich_tasks", build)


def _stored(db, value):
    return db.get_last_opinions(db.get_ioc_id(value))


DOMAIN = "harbour.example"
URL = f"https://{DOMAIN}/auth/verify.php"
PHISH_URL = "https://paypa1-secure-login.example/auth/verify.php"


def test_indicator_nobody_knows_reads_unknown(db, monkeypatch):
    _plan(monkeypatch, {})
    result = enrich.enrich_ioc(DOMAIN, "domain")
    assert result["final_score"] < 20
    assert (result["opinions"], result["risk_tier"]) == (0, "Unknown")
    assert result["classes"] == [] and _stored(db, DOMAIN) == 0


def test_registration_and_context_alone_are_not_an_opinion(db, monkeypatch):
    _plan(monkeypatch, {"domain": [("WHOIS", 10), ("crt.sh", 0), ("PDNS", 0)]})
    result = enrich.enrich_ioc(DOMAIN, "domain")
    assert result["final_score"] == 6 and result["risk_tier"] == "Unknown"


def test_one_source_with_a_clean_record_reads_safe(db, monkeypatch):
    _plan(monkeypatch, {"domain": [("VirusTotal", 0)]})
    result = enrich.enrich_ioc(DOMAIN, "domain")
    assert (result["opinions"], result["risk_tier"]) == (1, "Safe") and _stored(db, DOMAIN) == 1


def test_structure_evidence_keeps_its_tier(db, monkeypatch):
    _plan(monkeypatch, {"url": [("URL", 50)]})
    result = enrich.enrich_ioc(URL, "url")
    assert (result["final_score"], result["opinions"], result["risk_tier"]) == (25, 0, "Low")


def test_the_review_case_a_fresh_phish_url_is_unknown_not_safe(db, monkeypatch):
    # URL structure 16 -> 8; the look-alike host is unregistered: no source knows it.
    # (Brand list off: with it on, the host is caught as a look-alike instead;
    # see tests/test_builtin_brand_list.py.)
    monkeypatch.setenv("WATCHLIST_BUILTIN", "0")
    _plan(monkeypatch, {"url": [("URL", 16)]})
    result = enrich.enrich_ioc(PHISH_URL, "url")
    assert result["final_score"] < 20 and result["risk_tier"] == "Unknown"        # was "8 Safe"
    assert result["modules"]["Host"]["data"]["tier"] == "Unknown"
    assert result["modules"]["Host"]["data"]["opinions"] == 0 and _stored(db, PHISH_URL) == 0


def test_url_on_a_known_clean_host_reads_safe(db, monkeypatch):
    _plan(monkeypatch, {"url": [("URL", 16)], "domain": [("VirusTotal", 0), ("WHOIS", 10)]})
    result = enrich.enrich_ioc(URL, "url")
    assert (result["opinions"], result["risk_tier"]) == (1, "Safe")
    assert result["modules"]["Host"]["data"]["opinions"] == 1


def test_unknown_hash_and_allowlisted_address(db, monkeypatch):
    _plan(monkeypatch, {})
    assert enrich.enrich_ioc("a" * 64, "hash")["risk_tier"] == "Unknown"
    monkeypatch.setenv("ALLOWLIST_CIDRS", "198.51.100.0/24")
    allowed = enrich.enrich_ioc("198.51.100.7", "ip")
    assert allowed["allowlisted"] is True and score.result_tier(allowed) == "Safe"


def test_stream_path_carries_the_same_fields(db, monkeypatch):
    import asyncio

    _plan(monkeypatch, {"url": [("URL", 16)]})

    async def run():
        return [ev async for ev in enrich.enrich_ioc_stream(URL, "url")]

    final = asyncio.run(run())[-1]["result"]
    assert final["risk_tier"] == "Unknown" and final["opinions"] == 0 and final["classes"] == []


# ----------------------------------------------------------------- surfaces


def test_exports_say_unknown(db, monkeypatch):
    _plan(monkeypatch, {})
    result = enrich.enrich_ioc(DOMAIN, "domain")
    assert output._flatten_result(result)["risk_tier"] == "Unknown"
    markdown = output.to_markdown([result])
    assert "**Unknown**" in markdown and "not the same as safe" in markdown
    assert '"risk_tier": "Unknown"' in output.to_json([result])
    stix = output.to_stix([result])
    assert "shadowscope:tier:unknown" in stix and "(Unknown)" in stix


def test_cli_detail_view_says_unknown_and_names_the_class(db, monkeypatch):
    from ioc_tool.ui import cli

    _plan(monkeypatch, {"ip": [("TOR", 100, {"is_tor": True})]})
    tor = enrich.enrich_ioc("203.0.113.9", "ip")
    _plan(monkeypatch, {})
    unknown = enrich.enrich_ioc(DOMAIN, "domain")
    with cli.console.capture() as capture:
        cli.print_single_result(unknown)
        cli.print_single_result(tor)
    text = capture.get()
    assert f"{unknown['final_score']} (Unknown)" in text and "not the same as safe" in text
    assert "50 (Medium)" in text and "Class: Tor exit" in text


def test_cached_views_agree_with_the_fresh_result(db, monkeypatch):
    _plan(monkeypatch, {})
    enrich.enrich_ioc(DOMAIN, "domain")
    ioc_id = db.get_ioc_id(DOMAIN)
    assert report._ioc_facts(ioc_id, DOMAIN, "domain")["tier"] == "Unknown"
    assert [r["tier"] for r in search.search(DOMAIN)["rows"] if r["ioc"] == DOMAIN] == ["Unknown"]
    labels = [e["label"] for e in timeline.timeline_for(ioc_id) if e["kind"] == "score"]
    assert len(labels) == 1 and labels[0].endswith("· Unknown")

    # A row written before the column existed has no count: plain mapping.
    conn = db.get_db_connection()
    conn.execute("UPDATE iocs SET last_opinions = NULL WHERE id = ?", (ioc_id,))
    conn.commit()
    conn.close()
    assert db.get_last_opinions(ioc_id) is None and db.get_last_opinions(None) is None
    assert report._ioc_facts(ioc_id, DOMAIN, "domain")["tier"] == "Safe"


def test_dashboard_shape_from_fresh_and_from_cache(db, monkeypatch):
    _plan(monkeypatch, {})
    fresh = api._to_ui_shape(enrich.enrich_ioc(DOMAIN, "domain"), None)
    assert (fresh["tier"], fresh["opinions"], fresh["classes"]) == ("UNKNOWN", 0, [])

    # Rebuilt from cache: neither field is on the result, both are derived.
    rebuilt = {"ioc": "203.0.113.9", "type": "ip", "final_score": 0,
               "modules": {"IPinfo": _m(0, org="AS13335 Cloudflare, Inc.")}}
    shaped = api._to_ui_shape(rebuilt, None)
    assert shaped["tier"] == "UNKNOWN" and shaped["opinions"] == 0
    assert [c["key"] for c in shaped["classes"]] == ["cdn"]
    known = api._to_ui_shape({**rebuilt, "modules": {"AbuseIPDB": _m(0)}}, None)
    assert known["tier"] == "SAFE" and known["opinions"] == 1


def test_mcp_output_is_compact_and_carries_tier_and_labels(db, monkeypatch):
    pytest.importorskip("mcp", reason="MCP extra not installed")  # optional dependency
    from ioc_tool import mcp_server

    _plan(monkeypatch, {"ip": [("TOR", 100, {"is_tor": True})]})
    result = enrich.enrich_ioc("203.0.113.9", "ip")
    compact = mcp_server._shape(result, defang_output=False)
    assert compact["risk_tier"] == "Medium" and compact["classes"] == ["Tor exit"]
    verbose = mcp_server._shape(result, defang_output=False, verbose=True)
    assert verbose["classes"][0]["key"] == "tor_exit" and "TOR" in verbose["classes"][0]["evidence"]

    _plan(monkeypatch, {})
    enrich.enrich_ioc(DOMAIN, "domain")
    cached = mcp_server.show_cached(DOMAIN)
    assert cached["risk_tier"] == "Unknown" and cached["opinions"] == 0


# ------------------------------------------------------------- class labels


def _keys(ioc_type, modules):
    return [c["key"] for c in classify.classify(ioc_type, modules)]


def test_tor_exit_from_the_list_and_from_reverse_dns():
    listed = classify.classify("ip", {"TOR": _m(100, is_tor=True)})
    assert [(c["key"], c["label"]) for c in listed] == [("tor_exit", "Tor exit")] and "TOR" in listed[0]["evidence"]
    assert _keys("ip", {"rDNS": _m(0, ptr="berlin01.tor-exit.relay.example")}) == ["tor_exit"]
    assert _keys("ip", {"rDNS": _m(0, ptr="storage.motor-exit.example")}) == []


def test_the_review_case_a_tor_exit_is_not_cdn_fronted():
    # The old chip searched every payload for a provider name; a pulse or a
    # banner mentioning one was enough.
    modules = {
        "TOR": _m(100, is_tor=True),
        "OTX": _m(35, pulse_info={"count": 12, "pulses": [{"name": "Cloudflare and Akamai abuse"}]}),
        "Shodan": _m(0, org="Example Privacy Foundation", isp="Example Privacy Foundation",
                     data=[{"banner": "served via cloudflare"}], tags=[]),
        "IPinfo": _m(0, org="AS64500 Example Privacy Foundation", hostname="exit1.tor-exit.example"),
    }
    assert _keys("ip", modules) == ["tor_exit"]


@pytest.mark.parametrize(
    "host",
    ["dns.google", "one.one.one.one", "dns9.quad9.net", "dns.quad9.net", "resolver1.opendns.com", "DNS.Google."],
)
def test_public_resolver(host):
    labels = classify.classify("ip", {"IPinfo": _m(0, hostname=host)})
    assert [c["key"] for c in labels] == ["public_resolver"] and "IPinfo" in labels[0]["evidence"]


@pytest.mark.parametrize("host", ["dns.google.evil.example", "mydns.example", "dnsgoogle.example"])
def test_resolver_names_are_matched_whole(host):
    assert _keys("ip", {"rDNS": _m(0, ptr=host)}) == []


def test_scanners_and_common_services():
    benign = classify.classify("ip", {"GreyNoise": _m(0, noise=True, riot=False, classification="benign", name="Example Scanner")})
    assert benign[0]["key"] == "scanner" and "benign scanner, Example Scanner" in benign[0]["evidence"]
    hostile = classify.classify("ip", {"GreyNoise": _m(90, noise=True, classification="malicious", name="unknown")})
    assert hostile[0]["key"] == "scanner" and "seen scanning" in hostile[0]["evidence"]
    assert _keys("ip", {"rDNS": _m(0, ptr="pool-7.census.shodan.io")}) == ["scanner"]
    riot = classify.classify("ip", {"GreyNoise": _m(0, noise=False, riot=True, name="Example DNS")})
    assert [(c["key"], c["label"]) for c in riot] == [("common_service", "Common business service · Example DNS")]
    assert _keys("ip", {"GreyNoise": _m(0, noise=False, riot=False, classification="unknown")}) == []


@pytest.mark.parametrize(
    ("org", "expected"),
    [
        ("AS13335 Cloudflare, Inc.", ("cdn", "CDN edge · Cloudflare")),
        ("AS20940 Akamai International B.V.", ("cdn", "CDN edge · Akamai")),
        ("AS63949 Akamai Connected Cloud", ("cloud", "Cloud hosting · Linode")),     # hosting, not the CDN
        ("AS54113 Fastly, Inc.", ("cdn", "CDN edge · Fastly")),
        ("AS16509 Amazon.com, Inc.", ("cloud", "Cloud hosting · Amazon AWS")),
        ("AS24940 Hetzner Online GmbH", ("cloud", "Cloud hosting · Hetzner")),
        ("AS64500 Example Telecom", None),
        ("AS64501 Lawson Broadband", None),                                           # contains "aws"
    ],
)
def test_hosting_from_the_announcing_organisation(org, expected):
    labels = classify.classify("ip", {"IPinfo": _m(0, org=org)})
    assert [(c["key"], c["label"]) for c in labels] == ([expected] if expected else [])


def test_evidence_is_merged_and_order_is_stable():
    modules = {
        "IPinfo": _m(0, org="AS13335 Cloudflare, Inc.", hostname="one.one.one.one"),
        "Shodan": _m(0, isp="Cloudflare, Inc.", org="Example Research", tags=["cdn"]),
        "GreyNoise": _m(0, riot=True, name="Cloudflare Public DNS"),
        "AbstractAPI": _m(0, company={"name": "Cloudflare, Inc."}, security={"is_vpn": True}),
    }
    labels = classify.classify("ip", modules)
    assert [c["key"] for c in labels] == ["vpn", "public_resolver", "common_service", "cdn"]
    cdn = labels[-1]
    assert cdn["label"] == "CDN edge" and all(s in cdn["evidence"] for s in ("Shodan tag", "IPinfo", "AbstractAPI"))


def test_names_get_popularity_and_whitelist_labels():
    otx = _m(0, validation=[{"source": "majestic"}, {"source": "akamai"}, {"source": "whitelist"}])
    assert _keys("domain", {"OTX": otx}) == ["popular_site", "whitelisted"]
    assert _keys("url", {"OTX": _m(0, validation=[{"source": "alexa"}])}) == ["popular_site"]
    assert _keys("domain", {"OTX": _m(35, validation=[{"source": "tor_exits"}])}) == []
    assert _keys("hash", {"OTX": otx}) == []


@pytest.mark.parametrize("modules", [None, {}, [], "x", {"TOR": None}, {"IPinfo": {"data": "x"}},
                                     {"Shodan": _m(0, tags="cdn", hostnames="x")}, {"GreyNoise": _m(0, noise="yes")}])
def test_classify_tolerates_junk(modules):
    assert classify.classify("ip", modules) == []


def test_labels_never_change_the_score(db, monkeypatch):
    plain = [("AbuseIPDB", 68), ("VirusTotal", 65)]
    _plan(monkeypatch, {"ip": plain})
    before = enrich.enrich_ioc("203.0.113.9", "ip")["final_score"]
    _plan(monkeypatch, {"ip": [*plain, ("IPinfo", 0, {"org": "AS13335 Cloudflare, Inc.", "hostname": "one.one.one.one"})]})
    after = enrich.enrich_ioc("203.0.113.10", "ip")
    assert after["final_score"] == before == 71
    assert [c["key"] for c in after["classes"]] == ["public_resolver", "cdn"]
