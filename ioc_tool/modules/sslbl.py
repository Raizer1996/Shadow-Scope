"""abuse.ch SSL Blacklist (SSLBL) enrichment.

SSLBL is a free, no-auth blocklist of TLS certificate SHA-1 fingerprints
associated with malware C2 (Cobalt Strike, Quakbot, BazarLoader, etc.).
Same vendor / pattern as the URLhaus, ThreatFox, MalwareBazaar, and
Feodo modules.

abuse.ch publishes the certificate list as CSV only
(``Listingdate,SHA1,Listingreason`` under ``#`` comment lines); there is
no JSON file. We download the CSV, keep it on disk as a JSON list of
``{"Listingdate", "SHA1", "Listingreason"}`` and check incoming SHA-1
hashes against that copy. SSLBL is keyed exclusively on SHA-1 — MD5 /
SHA-256 hashes never produce hits and return ``None`` without making a
network call.

The list holds certificates only: the server a certificate was seen on is
not part of it, so ``dst_ip`` / ``dst_port`` are empty unless an entry
carries them.

Docs: https://sslbl.abuse.ch/blacklist/
List: https://sslbl.abuse.ch/blacklist/sslblacklist.csv
"""

from __future__ import annotations

import contextlib
import csv
import json
import os
import re
import time
from typing import Any

from ..core import http, paths

FEED_URL = "https://sslbl.abuse.ch/blacklist/sslblacklist.csv"
CACHE_FILE = os.path.join(paths.DATA_DIR, "sslbl_blacklist.json")
_DEFAULT_TTL_HOURS = 24.0
_TIMEOUT = 10  # preserve original tuned override

# Per-source bucket — blocklist refreshed on 24h TTL, low-and-slow.
_SOURCE = "sslbl"

_SHA1_RE = re.compile(r"[0-9a-fA-F]{40}")


def _ttl_seconds() -> float:
    raw = os.getenv("SSLBL_LIST_TTL_HOURS", "").strip()
    if not raw:
        return _DEFAULT_TTL_HOURS * 3600
    try:
        hours = float(raw)
    except ValueError:
        return _DEFAULT_TTL_HOURS * 3600
    if hours <= 0:
        return _DEFAULT_TTL_HOURS * 3600
    return hours * 3600


def _cache_is_stale() -> bool:
    if not os.path.exists(CACHE_FILE):
        return True
    try:
        return (time.time() - os.path.getmtime(CACHE_FILE)) > _ttl_seconds()
    except OSError:
        return True


def parse_csv(text: str) -> list[dict[str, str]]:
    """Rows of the SSLBL certificate CSV as ``{"Listingdate", "SHA1", "Listingreason"}``.

    Comment lines (``#``), blank lines and rows without a SHA-1 in the second
    column are left out, so an error page parses to nothing.
    """
    rows: list[dict[str, str]] = []
    lines = (line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#"))
    for row in csv.reader(lines):
        if len(row) < 2:
            continue
        sha1 = row[1].strip()
        if not _SHA1_RE.fullmatch(sha1):
            continue
        rows.append({
            "Listingdate": row[0].strip(),
            "SHA1": sha1.lower(),
            "Listingreason": row[2].strip() if len(row) > 2 else "",
        })
    return rows


def refresh_blocklist() -> bool:
    """Download the list and replace the local copy. False leaves the old copy as it is."""
    response = http.get(_SOURCE, FEED_URL, timeout=_TIMEOUT)
    if response is None:
        return False
    if response.status_code != 200:
        return False
    try:
        payload = parse_csv(response.text or "")
    except (csv.Error, TypeError, ValueError):
        return False
    if not payload:
        return False  # an empty or unreadable answer must not wipe a good list
    tmp = f"{CACHE_FILE}.tmp"
    try:
        os.makedirs(os.path.dirname(CACHE_FILE), exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        os.replace(tmp, CACHE_FILE)
    except OSError:
        with contextlib.suppress(OSError):
            os.remove(tmp)
        return False
    return True


def _load_index() -> dict[str, dict[str, Any]]:
    """Index entries by lowercased SHA-1."""
    if not os.path.exists(CACHE_FILE):
        return {}
    try:
        with open(CACHE_FILE) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, list):
        return {}
    index: dict[str, dict[str, Any]] = {}
    for entry in data:
        if not isinstance(entry, dict):
            continue
        sha1 = entry.get("SHA1") or entry.get("sha1") or entry.get("SHA-1")
        if isinstance(sha1, str):
            index[sha1.lower()] = entry
    return index


def enrich_hash(value: str) -> dict | None:
    """Look up a SHA-1 fingerprint in SSLBL. MD5 / SHA-256 inputs return ``None``."""
    if len(value) != 40:
        return None  # SSLBL is SHA-1-only; short-circuit non-SHA1 inputs
    if _cache_is_stale():
        refresh_blocklist()
    entry = _load_index().get(value.lower())
    if entry is None:
        return None
    return {
        "sha1": value.lower(),
        "listing_date": entry.get("Listingdate") or entry.get("listing_date"),
        "malware": entry.get("Listingreason") or entry.get("malware"),
        "dst_ip": entry.get("DstIP") or entry.get("dst_ip"),
        "dst_port": entry.get("DstPort") or entry.get("dst_port"),
    }
