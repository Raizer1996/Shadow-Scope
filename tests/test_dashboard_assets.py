"""The dashboard loads nothing from other hosts (2026-12 usage review).

It used to pull React and Babel from unpkg, a font from Google and map tiles
from OpenStreetMap: offline the page was blank, and every visit told three
other parties about it. The files now ship in ``web/static/vendor``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path

from fastapi.testclient import TestClient

from ioc_tool.web import api

STATIC = Path(api.STATIC_DIR)
VENDOR = STATIC / "vendor"
client = TestClient(api.app)


def _page_refs() -> list[str]:
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    return re.findall(r'(?:src|href)="([^"]+)"', html)


def test_page_loads_only_its_own_files():
    refs = _page_refs()
    assert len(refs) >= 10
    assert [ref for ref in refs if not ref.startswith("/static/")] == []


def test_every_file_the_page_names_exists():
    for ref in _page_refs():
        path = STATIC / ref.split("?")[0].removeprefix("/static/")
        assert path.is_file(), ref


def test_stylesheets_import_nothing_remote():
    for css in [*STATIC.glob("brutal/*.css"), VENDOR / "fonts" / "jetbrains-mono.css"]:
        text = css.read_text(encoding="utf-8")
        assert "@import" not in text, css.name
        assert re.findall(r"url\(\s*['\"]?https?:", text) == [], css.name


def test_font_stylesheet_points_at_files_that_ship():
    text = (VENDOR / "fonts" / "jetbrains-mono.css").read_text(encoding="utf-8")
    names = re.findall(r"url\(\./([^)]+)\)", text)
    assert len(names) == 6
    for name in names:
        assert (VENDOR / "fonts" / name).read_bytes()[:4] == b"wOF2", name


def test_vendored_files_are_the_published_bytes():
    manifest = json.loads((VENDOR / "manifest.json").read_text(encoding="utf-8"))
    listed = {entry["file"] for entry in manifest}
    on_disk = {
        path.relative_to(VENDOR).as_posix() for path in VENDOR.rglob("*")
        if path.is_file() and path.name not in ("manifest.json", "README.md") and path.parent.name != "licenses"
    }
    assert listed == on_disk
    for entry in manifest:
        digest = hashlib.sha384((VENDOR / entry["file"]).read_bytes()).digest()
        assert entry["integrity"] == "sha384-" + base64.b64encode(digest).decode(), entry["file"]
        assert entry["license"] and entry["source"]


def test_each_vendored_package_ships_its_licence():
    names = {path.name for path in (VENDOR / "licenses").iterdir()}
    assert names == {"react.txt", "react-dom.txt", "babel-standalone.txt", "leaflet.txt", "jetbrains-mono-OFL.txt"}


def test_dashboard_code_names_no_host_it_fetches_from_by_default():
    hosts: set[str] = set()
    for path in [*STATIC.glob("brutal/*"), *STATIC.glob("shared/*")]:
        hosts.update(re.findall(r"https?://([A-Za-z0-9.{}-]+)", path.read_text(encoding="utf-8")))
    hosts -= {"www.w3.org", "127.0.0.1", "localhost"}   # the SVG namespace; this app itself
    # Links the analyst may click, and the street map behind its own switch.
    assert hosts == {"cwe.mitre.org", "attack.mitre.org", "{s}.tile.openstreetmap.org"}


def test_street_map_is_off_until_switched_on():
    text = (STATIC / "brutal" / "features.jsx").read_text(encoding="utf-8")
    assert text.count("tile.openstreetmap.org/") == 1
    before, _, after = text.partition("L.tileLayer(")
    assert before.rstrip().endswith("if (tiles) {")
    assert 'localStorage.getItem("ss_map_tiles") === "1"' in text       # anything else: off


def test_static_files_are_revalidated_not_guessed():
    first = client.get("/static/shared/data.js")
    assert first.status_code == 200
    assert first.headers["cache-control"] == "no-cache"
    again = client.get("/static/shared/data.js", headers={"If-None-Match": first.headers["etag"]})
    assert again.status_code == 304 and again.headers["cache-control"] == "no-cache"
    assert client.get("/static/vendor/leaflet-1.9.4.css").headers["cache-control"] == "no-cache"
    assert client.get("/static/nope.js").status_code == 404


def test_shell_page_is_served_with_the_version_injected():
    page = client.get("/ui")
    assert page.status_code == 200 and "window.SHADOWSCOPE_VERSION" in page.text
    assert "unpkg.com" not in page.text and "googleapis" not in page.text
