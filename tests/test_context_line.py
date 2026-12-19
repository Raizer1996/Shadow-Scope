"""The CONTEXT line: what an indicator is, in a few short facts."""

from __future__ import annotations

import asyncio

import pytest

from ioc_tool.web import _synthesis
from ioc_tool.web.api import _synthesize_geo

IP_MODULES = {
    "Shodan": {"score": 0, "data": {
        "country_code": "NL", "country_name": "Netherlands", "city": "Amsterdam", "asn": "AS64501",
        "org": "Example Hosting BV", "hostnames": ["mail.host.example"], "ports": [22, 80, 443],
        "data": [{"port": 22, "transport": "tcp"}, {"port": 80, "transport": "tcp"}, {"port": 443, "transport": "tcp"}],
    }},
    "OTX": {"score": 60, "data": {"pulse_info": {"count": 2, "pulses": [
        {"adversary": "", "malware_families": [{"display_name": "Emotet"}]},
        {"adversary": "TA542", "malware_families": ["win.emotet"]},
    ]}}},
    "ThreatFox": {"score": 90, "data": {"malware": "win.emotet"}},
}


def test_ip_context():
    bits = _synthesis.context_bits("ip", "203.0.113.70", IP_MODULES, _synthesize_geo(IP_MODULES))
    assert bits[:3] == ["Amsterdam, Netherlands", "AS64501 Example Hosting BV", "rDNS mail.host.example"]
    assert bits[3].endswith("open ports")
    assert bits[-1] == "linked to Emotet, TA542"        # one family under two spellings, then the adversary
    assert _synthesis.context_bits("ip", "203.0.113.70", {}, None) == []


def test_families_keep_the_first_spelling_and_a_limit():
    assert _synthesis.families(IP_MODULES, limit=5) == ["Emotet", "TA542"]
    assert _synthesis.families({"MalwareBazaar": {"data": {"signature": "AgentTesla"}},
                                "VirusTotal": {"data": {"popular_threat_classification": {"suggested_threat_label": "trojan.agenttesla/msil"}}}}) == [
        "trojan.agenttesla/msil", "AgentTesla",
    ]
    assert _synthesis.families({}) == []


def test_domain_context():
    modules = {
        "WHOIS": {"score": 0, "data": {"registrar": "Example Registrar Ltd", "creation_date": "2026-11-30T10:00:00"}},
        "Heuristics": {"score": 40, "data": {"nrd": {"age_days": 19, "score": 40}}},
    }
    bits = _synthesis.context_bits("domain", "new-shop.example", modules)
    assert bits[:2] == ["registrar Example Registrar Ltd", "registered 2026-11-30 (19 d ago)"]
    from_vt = {"VirusTotal": {"score": 0, "data": {"registrar": "Other Registrar", "creation_date": 1764547200}}}
    assert _synthesis.context_bits("domain", "old.example", from_vt)[:2] == ["registrar Other Registrar", "registered 2025-12-01"]
    only_age = {"Heuristics": {"score": 40, "data": {"nrd": {"age_days": 3}}}}
    assert _synthesis.context_bits("domain", "new-shop.example", only_age) == ["3 d old"]


def test_hash_context():
    modules = {"VirusTotal": {"score": 80, "data": {
        "meaningful_name": "invoice.exe", "type_description": "Win32 EXE", "size": 734208,
        "first_submission_date": 1764547200,
    }}}
    assert _synthesis.context_bits("hash", "0" * 64, modules) == [
        "invoice.exe", "Win32 EXE", "717.0 KB", "first seen 2025-12-01",
    ]


def test_cve_context():
    modules = {
        "NVD": {"score": 98, "data": {"published": "2021-12-10T10:15:09.143",
                                      "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL"}}]}}},
        "EPSS": {"score": 97, "data": {"epss": "0.94358"}},
        "KEV": {"score": 100, "data": {"cveID": "CVE-2021-44228", "knownRansomwareCampaignUse": "Known"}},
    }
    assert _synthesis.context_bits("cve", "CVE-2021-44228", modules) == [
        "CVSS 10.0 CRITICAL", "EPSS 94.36%", "in CISA KEV (ransomware use)", "published 2021-12-10",
    ]
    assert _synthesis.context_bits("cve", "CVE-2099-0001", {}) == ["not in CISA KEV"]


def test_url_and_email_context():
    assert _synthesis.context_bits("url", "http://files.host.example:8080/a.exe", {}) == ["host files.host.example"]
    assert _synthesis.context_bits("email", "billing@pay.example", {}) == ["domain pay.example"]
    assert _synthesis.context_bits("asn", "AS64500", {}) == []


def test_odd_provider_data_never_raises():
    odd = {"NVD": {"data": {"metrics": {"cvssMetricV31": ["not a dict"]}}}, "EPSS": {"data": {"epss": "n/a"}},
           "OTX": {"data": {"pulse_info": {"pulses": ["x", None]}}}, "Shodan": "nope"}
    for ioc_type in ("ip", "domain", "hash", "cve", "url", "email"):
        assert isinstance(_synthesis.context_bits(ioc_type, "x", odd, {"hostnames": [None]}), list)


def test_mcp_result_carries_the_line(monkeypatch):
    pytest.importorskip("mcp")
    from ioc_tool import mcp_server

    async def fake_async(value, ioc_type, **kwargs):
        return {"ioc": value, "type": ioc_type, "final_score": 70, "modules": IP_MODULES}

    monkeypatch.setattr(mcp_server.enrich, "enrich_ioc_async", fake_async)
    out = asyncio.run(mcp_server.enrich_ioc("203.0.113.70"))
    assert out["context"].startswith("Amsterdam, Netherlands · AS64501 Example Hosting BV · rDNS mail.host.example · ")
    assert out["context"].endswith("linked to Emotet, TA542")
    assert "data" not in out["modules"]["Shodan"]                   # still the compact form

    fanged = asyncio.run(mcp_server.enrich_ioc("203.0.113.70", defang_output=True))
    assert "rDNS mail[.]host[.]example" in fanged["context"] and "Amsterdam, Netherlands" in fanged["context"]

    async def bare(value, ioc_type, **kwargs):
        return {"ioc": value, "type": ioc_type, "final_score": 0, "modules": {}}

    monkeypatch.setattr(mcp_server.enrich, "enrich_ioc_async", bare)
    assert "context" not in asyncio.run(mcp_server.enrich_ioc("AS64500"))
