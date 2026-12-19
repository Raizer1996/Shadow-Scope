"""Built-in brand list for the look-alike check (2026-12 usage review).

``WATCHLIST_DOMAINS`` is empty on a fresh install, so a phishing host built
from a digit-substituted brand and two credential words matched nothing.
"""

from __future__ import annotations

import pytest

from ioc_tool.core import enrich, heuristics, output, urlinfo


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in ("WATCHLIST_DOMAINS", "WATCHLIST_BUILTIN", "ALLOWLIST_DOMAINS", "ALLOWLIST_CIDRS", "URL_HOST_FLOOR"):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize(
    ("domain", "score", "kind", "brand", "token"),
    [
        ("secure-paypa1-login.com", 95, "confusable", "paypal", "paypa1"),     # the review case
        ("paypa1.com", 95, "confusable", "paypal", "paypa1"),
        ("rnicrosoft.com", 95, "confusable", "microsoft", "rnicrosoft"),
        ("g00gle.net", 95, "confusable", "google", "g00gle"),
        ("arnazon.co", 95, "confusable", "amazon", "arnazon"),
        ("app1e-id.com", 95, "confusable", "apple", "app1e"),
        ("micros0ft-support.com", 95, "confusable", "microsoft", "micros0ft"),
        ("login.netf1ix.tv", 95, "confusable", "netflix", "netf1ix"),            # subdomain ignored
        ("facebok.com", 60, "typo", "facebook", "facebok"),
        ("linkedln.com", 60, "typo", "linkedin", "linkedln"),
        ("steamcommunlty.com", 60, "typo", "steamcommunity", "steamcommunlty"),
        ("apple-id-verify.com", 60, "combo", "apple", "apple"),
        ("microsoft-login.net", 60, "combo", "microsoft", "microsoft"),
        ("dhl-payment.info", 60, "combo", "dhl", "dhl"),
        ("paypalsecure.com", 60, "combo", "paypal", "paypalsecure"),
        ("securepaypal.com", 60, "combo", "paypal", "securepaypal"),
        ("office365-login.com", 60, "combo", "office365", "office365"),
    ],
)
def test_lookalikes_are_flagged(domain, score, kind, brand, token):
    hit = heuristics.typosquat_check(domain)
    assert hit is not None
    assert (hit["score"], hit["kind"], hit["match"], hit["token"], hit["source"]) == (score, kind, brand, token, "builtin")


@pytest.mark.parametrize(
    "domain",
    [
        # the brands themselves, on any TLD
        "paypal.com", "google.com", "apple.com", "kraken.com", "chase.com", "github.io", "steamcommunity.com",
        # ordinary words one edit from a short brand
        "goggle.com", "paypay.jp", "stream.tv", "finance.com", "discard.io", "ample.com", "apply.com",
        "maple.ca", "chaser.com", "phase.com", "abode.com", "adore.com", "steal.com", "team.com",
        # a brand in a longer word, or beside a word that is not a credential lure
        "slackline.com", "zoomers.com", "steamboat.com", "telegraph.co.uk", "apple-farm.com",
        "amazon-rainforest.org", "paypal-community.com", "gitlab-runner.dev",
        # generic words left out of the list on purpose
        "visa-support.com", "hotel-booking-confirm.com", "ledger-account.com", "ups-battery-support.com",
        # credential words with no brand
        "market-update.com", "secure-login.example", "example.com",
        # canonical form equals a brand, but no substitution points at it
        "idoud.com",
        # too short to judge
        "dhl.de", "abc.com",
    ],
)
def test_ordinary_names_are_not_flagged(domain):
    assert heuristics.typosquat_check(domain) is None


def test_short_brands_need_more_than_a_typo():
    # One edit from a 5-7 letter brand is too common in ordinary words.
    assert heuristics.typosquat_check("amazom.com") is None
    assert heuristics.typosquat_check("netflex.com") is None
    # ... but the same typo of the user's own brand is flagged (looser rules).
    hit = heuristics.typosquat_check("amazom.com", watchlist=["amazon"])
    assert hit is not None and hit["score"] == 85


def test_switch_turns_the_builtin_list_off(monkeypatch):
    assert heuristics.typosquat_check("paypa1.com") is not None
    for value in ("0", "false", "No", " off "):
        monkeypatch.setenv("WATCHLIST_BUILTIN", value)
        assert heuristics.typosquat_check("paypa1.com") is None
    monkeypatch.setenv("WATCHLIST_BUILTIN", "1")
    assert heuristics.typosquat_check("paypa1.com") is not None


def test_explicit_watchlist_ignores_the_builtin_list():
    assert heuristics.typosquat_check("paypa1.com", watchlist=[]) is None
    assert heuristics.typosquat_check("paypa1.com", watchlist=["contoso"]) is None


def test_own_watchlist_and_builtin_list_work_together(monkeypatch):
    monkeypatch.setenv("WATCHLIST_DOMAINS", "contoso.com,facebook.com")
    own = heuristics.typosquat_check("cont0so.com")
    assert own is not None and (own["match"], own["source"], own["score"]) == ("contoso", "watchlist", 95)
    # The user's own entry scores a typo higher than the built-in rule would.
    typo = heuristics.typosquat_check("facebok.com")
    assert typo is not None and (typo["source"], typo["score"]) == ("watchlist", 85)
    # The built-in list still covers what the user's list does not.
    other = heuristics.typosquat_check("secure-paypa1-login.com")
    assert other is not None and (other["source"], other["match"]) == ("builtin", "paypal")
    # The user's own brand on its own label is never a look-alike.
    assert heuristics.typosquat_check("contoso.net") is None
    assert heuristics.typosquat_check("facebook.com") is None


def test_result_keeps_the_fields_older_code_reads():
    hit = heuristics.typosquat_check("paypa1.com")
    assert hit is not None
    assert {"score", "label", "match", "distance", "raw_distance", "confusables"} <= set(hit)
    assert hit["confusables"] == ["1→l"] and hit["distance"] == 0 and hit["raw_distance"] == 1
    watch = heuristics.typosquat_check("paypa1.com", watchlist=["paypal"])
    assert watch is not None and watch["source"] == "watchlist" and "kind" not in watch


def test_email_address_on_a_lookalike_domain():
    info = urlinfo.analyse_email("billing@paypa1-secure.com")
    flags = {f["id"]: f for f in info["flags"]}
    assert "lookalike" in flags and "paypal" in flags["lookalike"]["label"]
    assert all(f["id"] != "lookalike" for f in urlinfo.analyse_email("someone@gmail.com")["flags"])


def test_markdown_names_the_kind_of_match():
    combo = {"ioc": "apple-id-verify.com", "type": "domain", "final_score": 30,
             "modules": {"Heuristics": {"score": 60, "data": {"typosquat": heuristics.typosquat_check("apple-id-verify.com")}}}}
    text = output.to_markdown([combo])
    assert "Brand name `apple` next to a credential word" in text and "Typosquat of" not in text
    visual = {"ioc": "paypa1.com", "type": "domain", "final_score": 48,
              "modules": {"Heuristics": {"score": 95, "data": {"typosquat": heuristics.typosquat_check("paypa1.com")}}}}
    assert "Typosquat of `paypal` (distance 0, confusables: 1→l)" in output.to_markdown([visual])


# ------------------------------------------------------------- end to end


@pytest.fixture
def db(monkeypatch, tmp_path):
    from ioc_tool.core import database as _db

    monkeypatch.setattr(_db, "DB_PATH", str(tmp_path / "ioc.db"))
    _db.init_db()
    return _db


def _no_sources(monkeypatch):
    monkeypatch.setattr(enrich, "_build_enrich_tasks", lambda value, ioc_type, ioc_id: ([], set()))


def test_the_review_case_end_to_end(db, monkeypatch):
    """No source knows the host. It used to read 8 Safe."""
    _no_sources(monkeypatch)
    domain = enrich.enrich_ioc("secure-paypa1-login.com", "domain")
    typo = domain["modules"]["Heuristics"]["data"]["typosquat"]
    assert (typo["match"], typo["kind"]) == ("paypal", "confusable")
    assert domain["final_score"] == 48 and domain["risk_tier"] == "Medium"      # 95 x 0.5
    assert domain["opinions"] == 0                                              # evidence is its own structure

    url = enrich.enrich_ioc("https://secure-paypa1-login.com/auth/verify.php", "url")
    assert url["final_score"] >= 48 and url["risk_tier"] == "Medium"
    assert url["modules"]["Host"]["data"]["host"] == "secure-paypa1-login.com"


def test_combo_alone_stays_low_and_clean_names_are_untouched(db, monkeypatch):
    _no_sources(monkeypatch)
    combo = enrich.enrich_ioc("microsoft-login.net", "domain")
    assert combo["final_score"] == 30 and combo["risk_tier"] == "Low"           # 60 x 0.5
    clean = enrich.enrich_ioc("harbour.example", "domain")
    assert "typosquat" not in clean["modules"].get("Heuristics", {}).get("data", {})
    assert clean["risk_tier"] == "Unknown"
