"""Dashboard layout guards (2026-12 usage review, batch 5).

The dashboard is JSX compiled in the browser, so these are text checks on the
shipped files: cheap, and they catch a tab or a section quietly coming back.
"""

from __future__ import annotations

import re
from pathlib import Path

from ioc_tool.web import api

STATIC = Path(api.STATIC_DIR)
BRUTAL = STATIC / "brutal"


def _read(name: str) -> str:
    return (BRUTAL / name).read_text(encoding="utf-8")


def _function(source: str, name: str) -> str:
    start = source.index(f"function {name}(")
    following = re.search(r"^function \w+\(", source[start + 1:], re.M)
    return source[start:start + 1 + following.start()] if following else source[start:]


def test_one_indicators_tab_replaces_batch_and_search():
    app = _read("app.jsx")
    tab_ids = re.findall(r'\{ id: "(\w+)",\s+label:', app)
    assert tab_ids == ["enrich", "indicators", "watch", "cases", "lists", "diff", "cache"]
    assert set(re.findall(r'tab === "(\w+)"\s+&&', app)) == set(tab_ids)       # every tab renders something
    for gone in ("BatchView", "SearchView", '"batch"', '"search"'):
        assert gone not in app, gone
    screens = _read("screens.jsx")
    assert "function IndicatorsView(" in screens and "function AddIndicatorsPanel(" in screens
    assert "function BatchView(" not in screens and "function SearchView(" not in screens


def test_indicators_table_searches_adds_and_shows_change():
    view = _function(_read("screens.jsx"), "IndicatorsView")
    assert "/api/ui/search?" in view                       # one data source for the table
    assert "<AddIndicatorsPanel" in view                   # paste / import, from the old Batch tab
    assert "r.change" in view and "min_change" in view     # what moved, from the old Watch history
    assert "shadowscopeSubscribeEvents" in view            # refreshes when a score is recorded


def test_watch_tab_is_the_watchlist_only():
    watch = _function(_read("screens.jsx"), "WatchView")
    assert "<WatchlistPanel" in watch
    assert "shadowscopeRecent" not in watch and "watch-stream" not in watch


def test_first_screen_is_verdict_context_evidence_then_folds():
    view = _function(_read("enrich-view.jsx"), "EnrichView")
    render = view[[m.start() for m in re.finditer(r"^  return \(\n", view, re.M)][-1]:]
    order = [render.index(mark) for mark in (
        'className="verdict-line"', 'className="context-line"', "{sourcesBlock}", 'className="folds"')]
    assert order == sorted(order)
    first, folds = render[:order[3]], render[order[3]:]
    # Nothing heavy above the folds: no radar, map, analyst tools or pivots.
    for panel in ("<SpiderChart", "<NetworkGeoPanel", "<IpCorePanel", "<AnalystBar", "<PivotPanel",
                  "<ScoreHistorySparkline", "<IocTimeline", "<ScreenshotBlock", "<CveBlock",
                  "<HashCorePanel", "<DomainCorePanel"):
        assert panel not in first, panel
        assert panel in folds, panel
    assert folds.count("<Fold ") >= 9


def test_folds_start_closed_and_mount_their_body_only_when_open():
    source = _read("enrich-view.jsx")
    fold = _function(source, "Fold")
    assert "defaultOpen = false" in fold
    assert "{open && <div className=\"fold-body\">{children}</div>}" in fold
    view = _function(source, "EnrichView")
    assert re.findall(r"<Fold [^>]*defaultOpen", view) == ['<Fold id="llm" title="AI SUMMARY" summary="local model" defaultOpen']


def test_one_asset_version_across_the_page():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    versions = set(re.findall(r"\?v=(\d+)", html))
    assert len(versions) == 1, versions
    own = re.findall(r'(?:src|href)="(/static/(?:brutal|shared)/[^"]+)"', html)
    assert own and all("?v=" in ref for ref in own)


# ---------------------------------------------------------------------------
# Batch 6: the LIVE ticker is gone; Watch / Cases / Lists hide while empty
# ---------------------------------------------------------------------------


def test_live_ticker_is_gone():
    for name in ("app.jsx", "features.jsx", "screens.jsx", "enrich-view.jsx", "styles.css", "v2-overrides.css"):
        assert "ticker" not in _read(name).lower(), name


def test_optional_tabs_hide_only_when_known_empty_and_not_open():
    app = _read("app.jsx")
    assert 'const OPTIONAL_TABS = ["watch", "cases", "lists"];' in app
    # Hidden needs all three: optional, not the open tab, a known count of 0.
    assert "OPTIONAL_TABS.includes(t.id) && t.id !== tab && !!tabCounts && tabCounts[t.id] === 0" in app
    # A failed read makes the counts unknown, which shows every tab.
    assert ".catch(() => { if (alive) setTabCounts(null); })" in app
    # Hidden tabs stay reachable: the MORE menu and the shortcuts.
    topbar = _function(app, "TopBar")
    assert "tab-more-menu" in topbar and "hidden.map" in topbar
    for key, tab in (("w", "watch"), ("c", "cases"), ("l", "lists")):
        assert f'if (e2.key === "{key}") setTab("{tab}");' in app


def test_a_write_from_the_page_refreshes_the_tab_counts():
    data_js = (STATIC / "shared" / "data.js").read_text(encoding="utf-8")
    helper = data_js[data_js.index("window.ssApi = async function"):data_js.index("window.ssDownload")]
    assert 'if (method !== "GET")' in helper and 'new Event("ss-tabs-changed")' in helper
    assert 'window.addEventListener("ss-tabs-changed", load)' in _read("app.jsx")


def test_tab_counts_endpoint_counts_watch_cases_and_lists(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from ioc_tool.core import database

    monkeypatch.delenv("SHADOWSCOPE_API_TOKEN", raising=False)
    monkeypatch.setattr(database, "DB_PATH", str(tmp_path / "ioc.db"))
    database.init_db()
    client = TestClient(api.app)
    assert client.get("/api/ui/tabs").json() == {"watch": 0, "cases": 0, "lists": 0}

    ioc_id = database.add_or_update_ioc("evil.example", "domain")
    database.update_last_score(ioc_id, 30, 2)
    assert client.post("/api/ui/watchlist", json={"ioc": "evil.example", "threshold": 20}).status_code == 200
    assert client.post("/api/ui/cases", json={"name": "phish-dec"}).status_code == 200     # an empty case counts
    assert client.post("/api/ui/lists", json={"list": "block", "pattern": "bad.example"}).status_code == 200
    assert client.post("/api/ui/lists", json={"list": "allow", "pattern": "ours.example"}).status_code == 200
    assert client.get("/api/ui/tabs").json() == {"watch": 1, "cases": 1, "lists": 2}


def test_stylesheets_carry_no_rule_for_a_removed_layout():
    """The old hero split, watch feed and score block left no rules behind."""
    css = _read("styles.css") + _read("v2-overrides.css")
    for gone in (".hero-splitter", ".watch-stream", ".watch-row", ".score-num-big", ".geo-panel", ".timeline-zone"):
        assert gone not in css, gone
    assert css.count("{") == css.count("}")


# ---------------------------------------------------------------------------
# Deep link: /ui#ioc=<value> opens an indicator from the local cache
# ---------------------------------------------------------------------------


def _deep_link_handler() -> str:
    app = _read("app.jsx")
    return app[app.index("// DEEP-LINK-START"):app.index("// DEEP-LINK-END")]


def test_deep_link_is_read_on_load_and_when_the_address_changes():
    app = _read("app.jsx")
    assert "seeded.then(openDeepLink)" in app                       # after the strip, so it ends up open
    assert 'addEventListener("hashchange", openDeepLink)' in app
    assert 'removeEventListener("hashchange", openDeepLink)' in app
    helper = _function(app, "deepLinkIoc")
    assert "/^#ioc=(.+)$/" in helper and "decodeURIComponent" in helper and "2048" in helper


def test_deep_link_only_reads_the_cache_and_never_starts_a_lookup():
    """Anything can open a link, so opening one must not send an indicator anywhere."""
    handler = _deep_link_handler()
    assert "window.shadowscopeCached(value)" in handler
    for lookup in ("onEnrich", "shadowscopeFetch", "shadowscopePivot", "/api/ui/enrich"):
        assert lookup not in handler, lookup
    reader = (STATIC / "shared" / "data.js").read_text(encoding="utf-8")
    body = reader[reader.index("window.shadowscopeCached"):]
    body = body[:body.index("\n};") + 3]
    assert "/api/ui/cached?ioc=" in body and "encodeURIComponent" in body
    assert "r.status === 404) return null" in body
    assert "enrich" not in body


def test_deep_link_to_an_uncached_indicator_waits_in_the_input_bar():
    handler = _deep_link_handler()
    assert "setPrefill(" in handler and "press ENRICH" in handler
    app = _read("app.jsx")
    assert "prefill={prefill}" in app
    bar = _function(app, "InputBar")
    assert "setValue(prefill.text)" in bar
    # filling the bar is all it does: the lookup stays behind the button
    effect = bar[bar.index("if (!prefill) return;"):bar.index("}, [prefill]);")]
    assert "onEnrich" not in effect and "submit" not in effect
