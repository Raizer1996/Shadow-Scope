"""Shared pytest fixtures.

The session-level autouse fixture below disables every per-source rate
limit while the suite runs. Bucket gating is correctness-irrelevant for
the existing module tests (which mock the HTTP layer via ``responses``),
and leaving the buckets active makes the suite stall in ratelimit sleeps
when tests fire many enrichments back-to-back.

Tests that specifically exercise the rate-limit logic re-enable it
locally via the ``ioc_tool.core.ratelimit`` API.
"""

from __future__ import annotations

import os

import pytest


@pytest.fixture(autouse=True, scope="session")
def _dummy_abusech_key():
    """abuse.ch modules skip the request without ABUSECH_AUTH_KEY; the suite
    mocks the transport, so any value lets the existing tests run."""
    prev = os.environ.get("ABUSECH_AUTH_KEY")
    os.environ.setdefault("ABUSECH_AUTH_KEY", "test-auth-key")
    yield
    if prev is None:
        os.environ.pop("ABUSECH_AUTH_KEY", None)
    else:
        os.environ["ABUSECH_AUTH_KEY"] = prev


@pytest.fixture(autouse=True)
def _no_usage_counting(monkeypatch):
    """Keep mocked HTTP calls out of the quota meter.

    ``core.usage`` tallies every request into the active database. Most tests
    mock the transport without isolating ``DB_PATH``, so left on they would
    write fake counts into a developer's real cache. Tests of the meter
    itself re-enable it (``monkeypatch.delenv("SHADOWSCOPE_USAGE")``).
    """
    monkeypatch.setenv("SHADOWSCOPE_USAGE", "0")


@pytest.fixture(autouse=True, scope="session")
def _disable_rate_limits():
    """Flag every known source as rate-limit-disabled for the test run."""
    keys = (
        "VIRUSTOTAL", "ABUSEIPDB", "IPQS", "SHODAN", "OTX",
        "URLSCAN", "PULSEDIVE", "GREYNOISE", "ABSTRACT", "CENSYS",
        "WEBHOOK",
    )
    saved: dict[str, str | None] = {}
    for key in keys:
        env_key = f"RATELIMIT_{key}_DISABLE"
        saved[env_key] = os.environ.get(env_key)
        os.environ[env_key] = "1"
    yield
    for env_key, prev in saved.items():
        if prev is None:
            os.environ.pop(env_key, None)
        else:
            os.environ[env_key] = prev


@pytest.fixture(autouse=True)
def _isolated_feeds(monkeypatch, tmp_path_factory):
    """Offline feeds: an empty store per test and no background download.

    Without this a test would read the feed copy of whoever runs the suite,
    and a test that starts the app would start the refresher, which
    downloads from abuse.ch a few seconds later.
    """
    from ioc_tool.core import feeds

    monkeypatch.setattr(feeds, "DB_FILE", str(tmp_path_factory.mktemp("feeds") / "feeds.db"))
    monkeypatch.setenv("SHADOWSCOPE_FEEDS", "manual")


@pytest.fixture(autouse=True)
def _no_rdap(monkeypatch, tmp_path):
    """No test asks a registry: RDAP knows no server unless a test gives it one.

    Returns the real ``_servers_for`` for the tests of the bootstrap table.
    """
    from ioc_tool.modules import rdap

    real = rdap._servers_for
    monkeypatch.setattr(rdap, "_servers_for", lambda name: [])
    monkeypatch.setattr(rdap, "BOOTSTRAP_FILE", str(tmp_path / "rdap_dns.json"))
    monkeypatch.setattr(rdap, "_services", None)
    return real


@pytest.fixture(autouse=True)
def _no_llm_probe(monkeypatch):
    """No test looks for a model server on this machine.

    Returns the real probe function for the tests that exercise it (with
    ``requests.get`` replaced).
    """
    from ioc_tool.core import llm

    real = llm._probe
    monkeypatch.setattr(llm, "_probe", lambda base: None)
    monkeypatch.setattr(llm, "_probe_state", {})
    return real
