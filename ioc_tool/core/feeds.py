"""Offline feeds: abuse.ch database dumps, downloaded once a day, looked up here.

URLhaus and ThreatFox publish their databases as files. With a copy on this
machine an indicator can be checked against them without sending it anywhere
and without spending a query: the triage command and the local check read the
copy, and a live lookup falls back to it when the query API does not answer.

    urlhaus    recent.csv      URLs added in the past 30 days
    threatfox  full.csv.zip    every current indicator (abuse.ch expires them after 6 months)

The copy lives in its own SQLite file, ``<data dir>/feeds.db``, apart from the
main database: it is large (about 150 MB), rebuilt whole on every update and
worth nothing in a backup.

**The download address carries the Auth-Key.** abuse.ch serves these files at
``https://<host>/v2/files/exports/<Auth-Key>/<file>``. The address is therefore
a secret: it is built in one place (:func:`_fetch`) and never put in a log, an
exception message, a report or the database. A failed download is reported as
a reason ("HTTP 403", "timeout"), never with the address or the text of the
exception, since ``requests`` puts the address in that text.

Nothing here downloads on a lookup. Updates come from ``shadowscope feeds
update`` and, while the dashboard server or the MCP server runs, from a
background thread (``SHADOWSCOPE_FEEDS``: ``auto`` by default, ``manual`` for
the command only, ``off`` to ignore the feeds altogether).
"""

from __future__ import annotations

import contextlib
import csv
import io
import json
import logging
import os
import re
import sqlite3
import threading
import time
import zipfile
import zlib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from ..modules import _abusech
from . import http, paths

DB_FILE = os.path.join(paths.DATA_DIR, "feeds.db")

_SOURCE = "abusech_feeds"          # HTTP bucket / usage counter key
_DEFAULT_TTL_HOURS = 24.0
_TIMEOUT_S = 120
_MAX_BYTES = 400 * 1024 * 1024     # a download, or a file inside an archive, larger than this is refused
_LOCK_STALE_S = 15 * 60            # an update lock older than this is a crashed update's
_BATCH = 5000
_HOST_URLS_KEPT = 10               # URLs kept on a host row, the live ones first

# What an Auth-Key or a file name may consist of to be put in a download address.
_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{8,200}$")
_FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS feed_meta (
    feed TEXT PRIMARY KEY,
    fetched_at TEXT NOT NULL,
    rows INTEGER NOT NULL,
    file TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS feed_rows (
    value TEXT NOT NULL,
    kind TEXT NOT NULL,
    feed TEXT NOT NULL,
    n INTEGER NOT NULL,
    data BLOB NOT NULL,
    PRIMARY KEY (value, kind, feed, n)
) WITHOUT ROWID;
"""
# The table is its own index (no second copy of every URL) and ``data`` is
# zlib-compressed JSON: together about half the size of plain rows plus index.
# ``n`` only tells apart several rows for one value (an IP on two ports).

Row = tuple[str, str, dict[str, Any]]          # (kind, value, data)


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


def mode() -> str:
    """``auto`` (default), ``manual`` or ``off``, from ``SHADOWSCOPE_FEEDS``."""
    raw = os.getenv("SHADOWSCOPE_FEEDS", "").strip().lower()
    return raw if raw in ("auto", "manual", "off") else "auto"


def enabled() -> bool:
    return mode() != "off"


def _ttl_seconds() -> float:
    raw = os.getenv("SHADOWSCOPE_FEED_TTL_HOURS", "").strip()
    try:
        hours = float(raw) if raw else _DEFAULT_TTL_HOURS
    except ValueError:
        hours = _DEFAULT_TTL_HOURS
    return (hours if hours > 0 else _DEFAULT_TTL_HOURS) * 3600


# ---------------------------------------------------------------------------
# Reading the files
# ---------------------------------------------------------------------------


def _none(cell: str | None) -> str | None:
    """abuse.ch writes an empty field as ``None`` or leaves it blank."""
    text = (cell or "").strip()
    return None if text in ("", "None", "none", "null", "n/a") else text


def _utc(stamp: str | None) -> str | None:
    """``2026-12-18 07:11:06`` as the query API writes it: with `` UTC``."""
    text = _none(stamp)
    if text is None:
        return None
    return text if text.endswith("UTC") else f"{text} UTC"


def _tags(cell: str | None) -> list[str] | None:
    text = _none(cell)
    if text is None:
        return None
    tags = [t.strip() for t in text.split(",") if t.strip()]
    return tags or None


def _compact(data: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if v is not None}


def _csv_dicts(
    lines: Iterable[str], defaults: tuple[tuple[str, ...], ...], marker: str,
) -> Iterator[dict[str, str]]:
    """Rows of an abuse.ch CSV dump as dicts.

    The column names come from the file's own ``#`` header line when it has
    one naming ``marker``; otherwise from the known layout with as many
    columns as the row. Fields are quoted and separated by ``,`` or ``, ``.
    """
    columns: list[str] | None = None

    def data_lines() -> Iterator[str]:
        nonlocal columns
        for line in lines:
            if line.startswith("#"):
                names = [c.strip().strip('"').strip().lower() for c in line.lstrip("#").split(",")]
                if marker in names:
                    columns = names
                continue
            if line.strip():
                yield line

    for row in csv.reader(data_lines(), skipinitialspace=True):
        if len(row) < 3:
            continue
        names = columns
        if names is None:
            names = list(next((d for d in defaults if len(d) == len(row)), defaults[0]))
        yield dict(zip(names, row, strict=False))


def norm_url(url: str) -> str:
    """A URL as the feeds are keyed: scheme and host lower-cased, no trailing ``/``."""
    url = url.strip()
    try:
        parts = urlsplit(url)
    except ValueError:
        return url.rstrip("/")
    if not parts.scheme or not parts.netloc:
        return url.rstrip("/")
    rest = url[len(parts.scheme) + 3 + len(parts.netloc):]
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{rest}".rstrip("/")


def _host_of(url: str) -> str | None:
    try:
        host = urlsplit(url.strip()).hostname
    except ValueError:
        return None
    return host.lower().rstrip(".") if host else None


_URLHAUS_COLUMNS = (
    ("id", "dateadded", "url", "url_status", "last_online", "threat", "tags", "urlhaus_link", "reporter"),
)


def parse_urlhaus(lines: Iterable[str]) -> Iterator[Row]:
    """URLhaus ``recent.csv``: one ``url`` row per URL, then one ``host`` row per host.

    Both are shaped like the query API's answers (``/v1/url/`` and
    ``/v1/host/``), so the scoring that reads those reads these.
    """
    hosts: dict[str, list[dict[str, Any]]] = {}
    for row in _csv_dicts(lines, _URLHAUS_COLUMNS, "url"):
        url = _none(row.get("url"))
        if url is None or "://" not in url:
            continue
        entry = _compact({
            "id": _none(row.get("id")),
            "url": url,
            "url_status": _none(row.get("url_status")),
            "date_added": _utc(row.get("dateadded")),
            "last_online": _utc(row.get("last_online")),
            "threat": _none(row.get("threat")),
            "tags": _tags(row.get("tags")),
            "urlhaus_reference": _none(row.get("urlhaus_link")),
            "reporter": _none(row.get("reporter")),
        })
        host = _host_of(url)
        if host:
            entry["host"] = host
            hosts.setdefault(host, []).append(entry)
        yield ("url", norm_url(url), entry)
    for host, urls in hosts.items():
        # Live URLs first, then the newest: the score asks "is any still online".
        urls.sort(key=lambda u: (u.get("url_status") != "online", _reverse(u.get("date_added"))))
        kept = [
            _compact({k: u.get(k) for k in ("url", "url_status", "date_added", "threat", "tags")})
            for u in urls[:_HOST_URLS_KEPT]
        ]
        yield ("host", host, {
            "host": host,
            "url_count": len(urls),
            "urls_online": sum(1 for u in urls if u.get("url_status") == "online"),
            "urls": kept,
        })


def _reverse(stamp: Any) -> tuple[int, ...]:
    """Sort key that puts the latest ``YYYY-MM-DD HH:MM:SS`` first; undated last."""
    digits = [int(d) for d in re.findall(r"\d+", str(stamp or ""))[:6]]
    return tuple(-d for d in digits) if digits else (0,)


_THREATFOX_COLUMNS = (
    ("first_seen_utc", "ioc_id", "ioc_value", "ioc_type", "threat_type", "fk_malware", "malware_alias",
     "malware_printable", "last_seen_utc", "confidence_level", "is_compromised", "reference", "tags",
     "anonymous", "reporter"),
    ("first_seen_utc", "ioc_id", "ioc_value", "ioc_type", "threat_type", "fk_malware", "malware_alias",
     "malware_printable", "last_seen_utc", "confidence_level", "reference", "tags", "anonymous", "reporter"),
)


def _threatfox_key(ioc_type: str, value: str) -> tuple[str, str] | None:
    """Where a ThreatFox indicator is filed: ``(kind, value)`` in our terms."""
    if ioc_type == "ip:port":
        host = value.rsplit(":", 1)[0].strip("[]") if ":" in value else value
        return ("ip", host.lower()) if host else None
    if ioc_type == "domain":
        return ("domain", value.lower().rstrip("."))
    if ioc_type == "url":
        return ("url", norm_url(value))
    if ioc_type.endswith("_hash"):
        return ("hash", value.lower())
    return None


def parse_threatfox(lines: Iterable[str]) -> Iterator[Row]:
    """ThreatFox ``full.csv``: one row per indicator, shaped like ``search_ioc``'s answer."""
    for row in _csv_dicts(lines, _THREATFOX_COLUMNS, "ioc_value"):
        value = _none(row.get("ioc_value"))
        ioc_type = (_none(row.get("ioc_type")) or "").lower()
        if value is None:
            continue
        filed = _threatfox_key(ioc_type, value)
        if filed is None:
            continue
        confidence: int | None
        try:
            confidence = int(_none(row.get("confidence_level")) or "")
        except ValueError:
            confidence = None
        yield (filed[0], filed[1], _compact({
            "id": _none(row.get("ioc_id")),
            "ioc": value,
            "ioc_type": ioc_type,
            "threat_type": _none(row.get("threat_type")),
            "malware": _none(row.get("fk_malware")),
            "malware_printable": _none(row.get("malware_printable")),
            "malware_alias": _none(row.get("malware_alias")),
            "confidence_level": confidence,
            "first_seen": _utc(row.get("first_seen_utc")),
            "last_seen": _utc(row.get("last_seen_utc")),
            "reference": _none(row.get("reference")),
            "tags": _tags(row.get("tags")),
            "reporter": _none(row.get("reporter")),
        }))


# ---------------------------------------------------------------------------
# The feeds
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Feed:
    key: str
    name: str
    host: str
    default_file: str
    file_env: str
    covers: str
    parse: Callable[[Iterable[str]], Iterator[Row]]

    def file(self) -> str:
        """The file to download: the default, or a valid name from the environment."""
        raw = os.getenv(self.file_env, "").strip()
        return raw if raw and _FILE_RE.match(raw) else self.default_file


FEEDS: dict[str, Feed] = {
    "urlhaus": Feed(
        "urlhaus", "URLhaus", "urlhaus-api.abuse.ch", "recent.csv", "URLHAUS_FEED_FILE",
        "malware URLs added in the past 30 days", parse_urlhaus,
    ),
    "threatfox": Feed(
        "threatfox", "ThreatFox", "threatfox-api.abuse.ch", "full.csv.zip", "THREATFOX_FEED_FILE",
        "every current indicator (expired after 6 months)", parse_threatfox,
    ),
}


# ---------------------------------------------------------------------------
# Download
# ---------------------------------------------------------------------------


class _HideKey(logging.Filter):
    """Drops log records that hold the Auth-Key.

    urllib3 writes each request line, path included, to its debug log. With
    that log switched on the download address would land in it.
    """

    def __init__(self, key: str) -> None:
        super().__init__()
        self._key = key

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            return self._key not in record.getMessage()
        except Exception:
            return False


_HTTP_LOGGERS = ("urllib3.connectionpool", "urllib3", "requests")


def _fetch(feed: Feed) -> tuple[bytes | None, str | None]:
    """Download a feed's file. ``(bytes, None)`` or ``(None, reason)``.

    The only place the download address exists. The reason never holds it,
    nor the text of an exception.
    """
    key = _abusech.api_key()
    if not key:
        return None, f"no {_abusech.ENV_VAR} set"
    if not _KEY_RE.match(key):
        return None, f"{_abusech.ENV_VAR} holds characters a download address cannot carry"
    address = f"https://{feed.host}/v2/files/exports/{key}/{feed.file()}"
    hide = _HideKey(key)
    loggers = [logging.getLogger(name) for name in _HTTP_LOGGERS]
    for logger in loggers:
        logger.addFilter(hide)
    try:
        return _download(address)
    finally:
        for logger in loggers:
            logger.removeFilter(hide)


def _download(address: str) -> tuple[bytes | None, str | None]:
    # A ledger of our own, so the wrapper's reason for "no answer" (timeout,
    # connection error, rate limit) can be read back.
    ledger: dict[str, str] = {}
    token = http.failures_ctx.set(ledger)
    try:
        # No redirects: the file is served where it is asked for, and a
        # redirect would carry the address on to somewhere else.
        response = http.get(_SOURCE, address, timeout=_TIMEOUT_S, stream=True, allow_redirects=False)
    except Exception as exc:
        return None, f"request failed ({type(exc).__name__})"
    finally:
        http.failures_ctx.reset(token)
    if response is None:
        return None, ledger.get(_SOURCE) or "no answer"
    try:
        if response.status_code != 200:
            return None, f"HTTP {response.status_code}"
        chunks: list[bytes] = []
        size = 0
        for chunk in response.iter_content(chunk_size=1 << 16):
            size += len(chunk)
            if size > _MAX_BYTES:
                return None, "file larger than the size limit"
            chunks.append(chunk)
        return b"".join(chunks), None
    except Exception as exc:
        return None, f"download broke off ({type(exc).__name__})"
    finally:
        with contextlib.suppress(Exception):
            response.close()


def _text_lines(raw: bytes, zipped: bool) -> Iterator[str]:
    """The file's lines. An archive must hold exactly one file of a sane size."""
    if not zipped:
        yield from io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8", errors="replace", newline="")
        return
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        members = [m for m in archive.infolist() if not m.is_dir()]
        if len(members) != 1:
            raise ValueError("archive does not hold exactly one file")
        if members[0].file_size > _MAX_BYTES:
            raise ValueError("file in the archive is larger than the size limit")
        with archive.open(members[0]) as handle:
            yield from io.TextIOWrapper(handle, encoding="utf-8", errors="replace", newline="")


# ---------------------------------------------------------------------------
# Store
# ---------------------------------------------------------------------------


def _connect() -> sqlite3.Connection:
    paths.ensure_data_dir()
    conn = sqlite3.connect(DB_FILE, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.executescript(_SCHEMA)
    return conn


def _meta() -> dict[str, dict[str, Any]]:
    if not os.path.exists(DB_FILE):
        return {}
    try:
        conn = _connect()
        try:
            return {r["feed"]: dict(r) for r in conn.execute("SELECT feed, fetched_at, rows, file FROM feed_meta")}
        finally:
            conn.close()
    except sqlite3.Error:
        return {}


def _age_seconds(fetched_at: str | None) -> float | None:
    try:
        when = datetime.fromisoformat(str(fetched_at))
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0.0, (datetime.now(timezone.utc) - when).total_seconds())


def status() -> list[dict[str, Any]]:
    """One entry per feed: is there a copy, how old, how many rows."""
    meta = _meta()
    out: list[dict[str, Any]] = []
    for feed in FEEDS.values():
        row = meta.get(feed.key)
        age = _age_seconds(row["fetched_at"]) if row else None
        out.append({
            "feed": feed.key,
            "name": feed.name,
            "file": feed.file(),
            "covers": feed.covers,
            "present": row is not None,
            "rows": row["rows"] if row else 0,
            "fetched_at": row["fetched_at"] if row else None,
            "age_hours": round(age / 3600, 1) if age is not None else None,
            "fresh": age is not None and age <= _ttl_seconds(),
        })
    return out


def _lock_path(feed: Feed) -> str:
    return f"{DB_FILE}.{feed.key}.lock"


def _take_lock(feed: Feed) -> bool:
    """One update of a feed at a time, across the CLI, the server and the MCP server."""
    path = _lock_path(feed)
    paths.ensure_data_dir()
    for _ in range(2):
        try:
            os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
            return True
        except FileExistsError:
            try:
                if time.time() - os.path.getmtime(path) < _LOCK_STALE_S:
                    return False
                os.remove(path)
            except OSError:
                return False
        except OSError:
            return False
    return False


def _drop_lock(feed: Feed) -> None:
    with contextlib.suppress(OSError):
        os.remove(_lock_path(feed))


def update(feed_key: str, *, force: bool = False) -> dict[str, Any]:
    """Download one feed and replace the local copy with it.

    Returns ``{feed, ok, rows, ...}``: ``skipped: "fresh"`` when the copy is
    young enough and ``force`` is off, ``reason`` when it failed. A failed
    update leaves the copy that was there: the new rows replace the old ones
    in one transaction, and a file with no usable row is treated as a
    failure (a changed format must not empty the feed).
    """
    feed = FEEDS.get(feed_key)
    if feed is None:
        return {"feed": feed_key, "ok": False, "rows": 0, "reason": "no such feed"}
    if not enabled():
        return {"feed": feed.key, "ok": False, "rows": 0, "reason": "feeds are off (SHADOWSCOPE_FEEDS)"}
    current = next(s for s in status() if s["feed"] == feed.key)
    if current["fresh"] and not force:
        return {"feed": feed.key, "ok": True, "rows": current["rows"], "skipped": "fresh"}
    if not _take_lock(feed):
        return {"feed": feed.key, "ok": False, "rows": current["rows"], "reason": "another update is running"}
    try:
        raw, reason = _fetch(feed)
        if raw is None:
            return {"feed": feed.key, "ok": False, "rows": current["rows"], "reason": reason or "no answer"}
        file_name = feed.file()
        conn = _connect()
        try:
            count = 0
            with conn:
                conn.execute("DELETE FROM feed_rows WHERE feed = ?", (feed.key,))
                insert = "INSERT INTO feed_rows (value, kind, feed, n, data) VALUES (?, ?, ?, ?, ?)"
                batch: list[tuple[str, str, str, int, bytes]] = []
                for kind, value, data in feed.parse(_text_lines(raw, file_name.lower().endswith(".zip"))):
                    packed = zlib.compress(json.dumps(data, separators=(",", ":")).encode("utf-8"), 6)
                    batch.append((value, kind, feed.key, count + len(batch), packed))
                    if len(batch) >= _BATCH:
                        conn.executemany(insert, batch)
                        count += len(batch)
                        batch = []
                if batch:
                    conn.executemany(insert, batch)
                    count += len(batch)
                if count == 0:
                    raise ValueError("no usable row")
                conn.execute(
                    "INSERT INTO feed_meta (feed, fetched_at, rows, file) VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(feed) DO UPDATE SET fetched_at = excluded.fetched_at, "
                    "rows = excluded.rows, file = excluded.file",
                    (feed.key, datetime.now(timezone.utc).isoformat(timespec="seconds"), count, file_name),
                )
        except (ValueError, zipfile.BadZipFile, csv.Error, sqlite3.Error) as exc:
            detail = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
            return {
                "feed": feed.key, "ok": False, "rows": current["rows"],
                "reason": f"file not usable ({detail}); the previous copy is kept",
            }
        finally:
            conn.close()
        return {"feed": feed.key, "ok": True, "rows": count}
    finally:
        _drop_lock(feed)


def update_all(*, force: bool = False) -> list[dict[str, Any]]:
    return [update(key, force=force) for key in FEEDS]


# ---------------------------------------------------------------------------
# The small lists (Feodo, SSLBL, Tor exits, CISA KEV)
# ---------------------------------------------------------------------------
#
# Each of these modules downloads its own list the first time a live lookup
# needs it. They are listed here so one command (``shadowscope feeds update``)
# prepares everything a local check reads. No key needed, a few MB together.


def _lists() -> dict[str, tuple[str, Any, Callable[[], bool]]]:
    from ..modules import feodo, kev, sslbl, tor  # here: these modules import this package

    return {
        "feodo": ("Feodo", feodo, feodo.refresh_blocklist),
        "sslbl": ("SSLBL", sslbl, sslbl.refresh_blocklist),
        "tor": ("Tor exits", tor, tor.update_tor_list),
        "kev": ("CISA KEV", kev, lambda: kev._download_catalog() is not None),
    }


def lists_status() -> list[dict[str, Any]]:
    """One entry per small list: is the file there, how old, still fresh."""
    out: list[dict[str, Any]] = []
    for key, (name, module, _) in _lists().items():
        try:
            age: float | None = max(0.0, time.time() - os.path.getmtime(module.CACHE_FILE))
            present = os.path.getsize(module.CACHE_FILE) > 0
        except OSError:
            age, present = None, False
        out.append({
            "list": key,
            "name": name,
            "file": os.path.basename(module.CACHE_FILE),
            "present": present,
            "age_hours": round(age / 3600, 1) if present and age is not None else None,
            "fresh": present and not module._cache_is_stale(),
        })
    return out


def update_lists(*, force: bool = False) -> list[dict[str, Any]]:
    """Download the small lists that are missing or old. ``{list, ok, skipped?}`` each."""
    state = {row["list"]: row for row in lists_status()}
    out: list[dict[str, Any]] = []
    for key, (_, _, refresh) in _lists().items():
        if state[key]["fresh"] and not force:
            out.append({"list": key, "ok": True, "skipped": "fresh"})
            continue
        try:
            ok = bool(refresh())
        except Exception:
            ok = False
        out.append({"list": key, "ok": ok} if ok else {"list": key, "ok": False, "reason": "download failed"})
    return out


# ---------------------------------------------------------------------------
# Lookup: reads the local copy, never the network
# ---------------------------------------------------------------------------


def _rows(feed_key: str, kind: str, value: str) -> list[dict[str, Any]]:
    if not enabled() or not os.path.exists(DB_FILE):
        return []
    try:
        conn = _connect()
        try:
            found = conn.execute(
                "SELECT data FROM feed_rows WHERE value = ? AND kind = ? AND feed = ?",
                (value, kind, feed_key),
            ).fetchall()
            stamp = conn.execute("SELECT fetched_at FROM feed_meta WHERE feed = ?", (feed_key,)).fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return []
    out: list[dict[str, Any]] = []
    for row in found:
        try:
            data = json.loads(zlib.decompress(row["data"]))
        except (ValueError, TypeError, zlib.error):
            continue
        if isinstance(data, dict):
            # Says where the answer came from and how old that copy is.
            data["via"] = "feed"
            data["feed_date"] = stamp["fetched_at"] if stamp else None
            out.append(data)
    return out


def urlhaus_url(url: str) -> dict[str, Any] | None:
    """The URLhaus entry for a URL, or None. Shaped like the ``/v1/url/`` answer."""
    found = _rows("urlhaus", "url", norm_url(url))
    return found[0] if found else None


def urlhaus_host(host: str) -> dict[str, Any] | None:
    """The URLs URLhaus lists on a host, or None. Shaped like the ``/v1/host/`` answer."""
    found = _rows("urlhaus", "host", host.strip().lower().rstrip("."))
    return found[0] if found else None


def threatfox(value: str, ioc_type: str) -> dict[str, Any] | None:
    """The ThreatFox entry for an IP, domain, URL or hash: the most confident one, or None."""
    if ioc_type == "url":
        key = norm_url(value)
    else:
        key = value.strip().lower().rstrip(".") if ioc_type == "domain" else value.strip().lower()
    found = _rows("threatfox", ioc_type, key)
    if not found:
        return None
    return max(found, key=lambda d: d.get("confidence_level") or 0)


# ---------------------------------------------------------------------------
# Background refresh for the long-running processes
# ---------------------------------------------------------------------------

_refresher: threading.Thread | None = None
_refresher_lock = threading.Lock()


def start_background_refresh(*, check_every_s: float = 3600.0, first_after_s: float = 5.0) -> bool:
    """Keep the feeds fresh while this process runs. True when a thread was started.

    Only in ``auto`` mode with an Auth-Key set, and once per process. The
    thread is a daemon: an update cut off by the process ending leaves the
    previous copy in place.
    """
    global _refresher
    if mode() != "auto" or not _abusech.configured():
        return False
    with _refresher_lock:
        if _refresher is not None and _refresher.is_alive():
            return False

        def loop() -> None:
            time.sleep(first_after_s)
            while True:
                for key in FEEDS:
                    # never take the process down; the next round tries again
                    with contextlib.suppress(Exception):
                        update(key)
                time.sleep(check_every_s)

        _refresher = threading.Thread(target=loop, name="shadowscope-feeds", daemon=True)
        _refresher.start()
        return True
