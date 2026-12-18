"""Extractor: what is left out of a lookup, and what is newly picked up.

Covers the 2026-12 usage review: a private address was sent to eight
providers, ``v7.12.3.4`` was read as an IP, ``verify.php`` as a domain,
"report at example.com" became a mailbox, a CVE id was missed and the MD5
and SHA-256 of one file were looked up twice.
"""

from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient

from ioc_tool.core import allowlist, defang, enrich, extractor, internal
from ioc_tool.web import api

MD5 = "a" * 32
SHA1 = "b" * 40
SHA256 = "c" * 64


def _ignored(text: str) -> dict[str, str]:
    return {i["value"]: i["reason"] for i in extractor.extract(text).ignored}


# ------------------------------------------------------------------ internal


@pytest.mark.parametrize(
    "ip",
    ["10.20.4.17", "172.16.0.9", "192.168.1.5", "127.0.0.1", "169.254.10.1",
     "100.83.143.47", "0.0.0.0", "224.0.0.251", "255.255.255.255"],
)
def test_internal_addresses_are_ignored_not_extracted(ip):
    ex = extractor.extract(f"src={ip} dst=8.8.8.8")
    assert ex.iocs == {"ip": ["8.8.8.8"]}
    assert ex.ignored == [{"value": ip, "type": "ip", "reason": "internal_address"}]


def test_documentation_ranges_stay_extractable():
    # Placeholders in reports; looking one up discloses nothing.
    assert extractor.extract_iocs("seen 203.0.113.9 and 198.51.100.42")["ip"] == [
        "203.0.113.9", "198.51.100.42",
    ]


def test_internal_names_urls_and_mailboxes_are_ignored():
    text = (
        "dc01.corp.local and nas.lan talked to http://fileserver/share, "
        "http://192.168.1.5/a.dat and http://intranet.internal/x; "
        "mail soc@corp.local, also billing@evil-mail.net"
    )
    ex = extractor.extract(text)
    assert ex.iocs == {"email": ["billing@evil-mail.net"]}
    assert _ignored(text) == {
        "dc01.corp.local": "internal_name",
        "nas.lan": "internal_name",
        "http://fileserver/share": "internal_name",
        "http://192.168.1.5/a.dat": "internal_address",
        "192.168.1.5": "internal_address",
        "http://intranet.internal/x": "internal_name",
        "intranet.internal": "internal_name",
        "soc@corp.local": "internal_name",
    }


@pytest.mark.parametrize(
    ("value", "ioc_type", "expected"),
    [
        ("10.0.0.1", "ip", "internal_address"),
        ("fe80::1", "ip", "internal_address"),
        ("fd12:3456::1", "ip", "internal_address"),
        ("8.8.8.8", "ip", None),
        ("2606:4700:4700::1111", "ip", None),
        ("printer.lan", "domain", "internal_name"),
        ("nas.home.arpa", "domain", "internal_name"),
        ("localhost", "domain", "internal_name"),
        ("evil.com", "domain", None),
        ("corporate.com", "domain", None),          # suffix match is per label
        ("http://10.1.1.1:8080/login", "url", "internal_address"),
        ("https://wiki.corp/page", "url", "internal_name"),
        ("https://evil.com/corp.local", "url", None),
        ("admin@mail.internal", "email", "internal_name"),
        ("admin@evil.com", "email", None),
        (SHA256, "hash", None),
    ],
)
def test_internal_reason(value, ioc_type, expected):
    assert internal.reason(value, ioc_type) == expected


def test_allowlist_short_circuits_internal_without_configuration(monkeypatch):
    monkeypatch.delenv("ALLOWLIST_CIDRS", raising=False)
    monkeypatch.delenv("ALLOWLIST_DOMAINS", raising=False)
    assert allowlist.is_allowlisted("192.168.1.5", "ip") == {
        "reason": "internal", "match": "internal_address",
    }
    assert allowlist.is_allowlisted("dc01.corp.local", "domain") == {
        "reason": "internal", "match": "internal_name",
    }
    assert allowlist.is_allowlisted("8.8.8.8", "ip") is None
    assert allowlist.is_allowlisted("evil.com", "domain") is None


def test_configured_allowlist_rule_wins_over_internal(monkeypatch):
    monkeypatch.setenv("ALLOWLIST_CIDRS", "10.0.0.0/8")
    assert allowlist.is_allowlisted("10.1.2.3", "ip") == {"reason": "cidr", "match": "10.0.0.0/8"}


def test_direct_lookup_of_internal_address_calls_no_source(monkeypatch, tmp_path):
    """Typed in directly (not via the extractor) it still never leaves."""
    from ioc_tool.core import database as _db

    monkeypatch.setattr(_db, "DB_PATH", str(tmp_path / "ioc.db"))
    _db.init_db()
    monkeypatch.delenv("ALLOWLIST_CIDRS", raising=False)

    def boom(*args, **kwargs):
        raise AssertionError("an internal address must not reach a source")

    monkeypatch.setattr(enrich, "_build_enrich_tasks", boom)
    result = enrich.enrich_ioc("192.168.1.5", "ip")
    assert result["allowlisted"] is True and result["final_score"] == 0
    assert result["modules"]["Allowlist"]["data"] == {
        "reason": "internal", "match": "internal_address",
    }


# ------------------------------------------------------------------- version


@pytest.mark.parametrize(
    "text",
    ["agent v7.12.3.4 installed", "Version 7.12.3.4", "build: 7.12.3.4",
     "firmware=7.12.3.4", "release 7.12.3.4", "rev. 7.12.3.4", "ver 7.12.3.4"],
)
def test_version_numbers_are_not_addresses(text):
    ex = extractor.extract(text)
    assert "ip" not in ex.iocs
    assert ex.ignored == [{"value": "7.12.3.4", "type": "ip", "reason": "version_string"}]


@pytest.mark.parametrize(
    "text",
    ["IPv4 7.12.3.4", "server 7.12.3.4", "dev=7.12.3.4", "http://7.12.3.4/x", "srv:7.12.3.4"],
)
def test_ordinary_context_keeps_the_address(text):
    assert extractor.extract_iocs(text)["ip"] == ["7.12.3.4"]


def test_address_seen_both_ways_is_kept():
    ex = extractor.extract("agent v7.12.3.4 then a connection from 7.12.3.4")
    assert ex.iocs == {"ip": ["7.12.3.4"]} and ex.ignored == []


# ------------------------------------------------------------- junk and prose


def test_spaced_at_in_prose_does_not_invent_a_mailbox():
    ex = extractor.extract("Send the report at example.com before noon")
    assert "email" not in ex.iocs
    assert ex.iocs == {"domain": ["example.com"]}


def test_bracketed_at_still_refangs_in_prose():
    assert extractor.extract_iocs("contact attacker[at]evil[.]com")["email"] == ["attacker@evil.com"]


def test_single_value_refang_keeps_the_spaced_form():
    assert defang.refang("user at evil.com") == "user@evil.com"
    assert defang.refang("user at evil.com", prose=True) == "user at evil.com"


@pytest.mark.parametrize(
    "name",
    ["verify.php", "login.aspx", "index.jsp", "page.html", "app.js", "site.css",
     "invoice.docx", "sheet.xlsx", "setup.msi", "shortcut.lnk", "disk.iso", "blob.dat"],
)
def test_more_filenames_are_not_domains(name):
    assert "domain" not in extractor.extract_iocs(f"dropped {name} on disk")


def test_url_path_and_query_never_become_domains():
    result = extractor.extract_iocs("GET http://evil.com/a/b.min.js?next=other.org&f=x.dat done")
    assert result["domain"] == ["evil.com"]


# ----------------------------------------------------------------- cve / asn


def test_cve_and_asn_are_extracted():
    result = extractor.extract_iocs(
        "Exploit of CVE-2024-3400 (and cve-2023-1234) from AS15169 and ASN0013335."
    )
    assert result["cve"] == ["CVE-2024-3400", "CVE-2023-1234"]
    assert result["asn"] == ["AS15169", "AS13335"]


def test_lowercase_as_in_prose_is_not_an_asn():
    assert "asn" not in extractor.extract_iocs("as15169 said, as1 expected")


# -------------------------------------------------------------------- hashes


def test_hashes_on_one_line_are_one_file():
    ex = extractor.extract(f"sample.bin,{MD5},{SHA1},{SHA256}")
    assert ex.iocs == {"hash": [SHA256]}
    assert ex.ignored == [
        {"value": MD5, "type": "hash", "reason": "same_file", "same_as": SHA256},
        {"value": SHA1, "type": "hash", "reason": "same_file", "same_as": SHA256},
    ]


def test_labelled_hashes_on_consecutive_lines_are_one_file():
    ex = extractor.extract(f"MD5: {MD5}\nSHA-1: {SHA1}\nSHA256: {SHA256}\n")
    assert ex.iocs == {"hash": [SHA256]}
    assert {i["value"] for i in ex.ignored} == {MD5, SHA1}


def test_plain_hash_list_is_never_merged():
    other = "d" * 64
    ex = extractor.extract(f"{MD5}\n{SHA256}\n{other}\n")
    assert ex.iocs == {"hash": [MD5, SHA256, other]} and ex.ignored == []


def test_two_hashes_of_one_kind_on_a_line_are_two_files():
    other = "d" * 64
    ex = extractor.extract(f"{SHA256} {other}")
    assert ex.iocs == {"hash": [SHA256, other]} and ex.ignored == []


def test_md5_only_pair_keeps_sha1():
    ex = extractor.extract(f"md5 {MD5} sha1 {SHA1}")
    assert ex.iocs == {"hash": [SHA1]}


def test_hash_that_also_stands_alone_is_kept():
    ex = extractor.extract(f"{MD5},{SHA256}\nlater only {MD5} was seen")
    assert ex.iocs == {"hash": [MD5, SHA256]} and ex.ignored == []


def test_labelled_run_broken_by_a_gap_is_not_merged():
    ex = extractor.extract(f"MD5: {MD5}\n\nSHA256: {SHA256}")
    assert ex.iocs == {"hash": [MD5, SHA256]} and ex.ignored == []


# ------------------------------------------------------------------- callers


ALERT = (
    "host 10.20.4.17 (agent v7.12.3.4) beaconed to 185.220.101.5 and "
    "hxxps://login-paypa1[.]com/verify.php?id=7 exploiting CVE-2024-3400\n"
    f"{MD5},{SHA256}\n"
)


def test_extract_iocs_keeps_the_dict_shape():
    assert extractor.extract_iocs(ALERT) == {
        "ip": ["185.220.101.5"],
        "domain": ["login-paypa1.com"],
        "url": ["https://login-paypa1.com/verify.php?id=7"],
        "hash": [SHA256],
        "cve": ["CVE-2024-3400"],
    }
    assert extractor.extract_iocs("") == {}


def test_mcp_extract_reports_ignored_and_enriches_only_the_rest(monkeypatch):
    pytest.importorskip("mcp", reason="MCP extra not installed")  # optional dependency
    from ioc_tool import mcp_server

    asked: list[str] = []

    async def fake_many(typed, *, no_cache=False):
        asked.extend(v for v, _ in typed)
        return [{"ioc": v, "type": t, "modules": {}, "final_score": 0} for v, t in typed]

    monkeypatch.setattr(mcp_server.enrich, "enrich_many_async", fake_many)
    out = asyncio.run(mcp_server.extract_and_enrich(ALERT))
    assert {i["value"]: i["reason"] for i in out["ignored"]} == {
        "10.20.4.17": "internal_address",
        "7.12.3.4": "version_string",
        MD5: "same_file",
    }
    assert set(asked) == {
        "185.220.101.5", "login-paypa1.com", "https://login-paypa1.com/verify.php?id=7",
        SHA256, "CVE-2024-3400",
    }
    assert "ignored" not in asyncio.run(mcp_server.extract_and_enrich("8.8.8.8", enrich_found=False))


def test_ui_extract_lists_ignored_and_filters_whole_line_tokens(monkeypatch):
    monkeypatch.delenv("SHADOWSCOPE_API_TOKEN", raising=False)
    client = TestClient(api.app)
    body = client.post(
        "/api/ui/extract",
        json={"text": "192.168.1.5\nprinter.lan\n8.8.8.8\n" + ALERT},
    ).json()
    values = {i["value"] for i in body["iocs"]}
    assert "8.8.8.8" in values and "CVE-2024-3400" in values and SHA256 in values
    assert not values & {"192.168.1.5", "printer.lan", "10.20.4.17", "7.12.3.4", MD5}
    assert {i["value"]: i["reason"] for i in body["ignored"]} == {
        "192.168.1.5": "internal_address",
        "printer.lan": "internal_name",
        "10.20.4.17": "internal_address",
        "7.12.3.4": "version_string",
        MD5: "same_file",
    }


def test_rest_extract_returns_ignored(monkeypatch):
    monkeypatch.delenv("SHADOWSCOPE_API_TOKEN", raising=False)

    async def fake(value, ioc_type, **kwargs):
        return {"ioc": value, "type": ioc_type, "modules": {}, "final_score": 0}

    monkeypatch.setattr(api.enrich, "enrich_ioc_async", fake)
    body = TestClient(api.app).post("/extract", json={"text": ALERT}).json()
    assert {r["ioc"] for r in body["results"]} == {
        "185.220.101.5", "login-paypa1.com", "https://login-paypa1.com/verify.php?id=7",
        SHA256, "CVE-2024-3400",
    }
    assert {i["value"] for i in body["ignored"]} == {"10.20.4.17", "7.12.3.4", MD5}
