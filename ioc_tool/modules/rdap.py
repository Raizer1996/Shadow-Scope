"""Domain registration data over RDAP.

RDAP (RFC 9082 / 9083) is the registries' HTTPS + JSON replacement for
WHOIS on port 43: it passes through web proxies, needs no text parsing and
gives dates in one format. The registry to ask is found in the IANA
bootstrap file (RFC 9224), kept locally for a week, so the domain is sent
to its own registry and to nobody else.

``lookup_domain`` returns a record with the keys the WHOIS module has always
produced (``creation_date``, ``registrar``, ...), ``None`` when the registry
says the name does not exist, or :data:`NO_SERVER` when RDAP cannot answer
(no RDAP service for the TLD, or the service failed) and the caller should
fall back to WHOIS.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlsplit

from ..core import http, paths
from ..core.related import registered_domain

_SOURCE = "rdap"
BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
BOOTSTRAP_FILE = os.path.join(paths.DATA_DIR, "rdap_dns.json")
_BOOTSTRAP_TTL_S = 7 * 86400
_TIMEOUT_S = 10.0
_ACCEPT = {"Accept": "application/rdap+json, application/json"}

# "RDAP has no answer for this name": not the same as "no such domain" (None).
NO_SERVER: Any = object()

_lock = threading.Lock()
_services: dict[str, list[str]] | None = None
_services_at = 0.0


def enabled() -> bool:
    """``SHADOWSCOPE_RDAP=off`` goes straight to WHOIS."""
    return os.getenv("SHADOWSCOPE_RDAP", "on").strip().lower() not in ("0", "off", "false", "no")


# ---------------------------------------------------------------------------
# Bootstrap: which server answers for which TLD
# ---------------------------------------------------------------------------


def _parse_bootstrap(payload: Any) -> dict[str, list[str]]:
    """``{tld: [base urls]}`` from the IANA file, https first. ``{}`` on any other shape."""
    out: dict[str, list[str]] = {}
    services = payload.get("services") if isinstance(payload, dict) else None
    for entry in services if isinstance(services, list) else []:
        if not (isinstance(entry, list) and len(entry) == 2):
            continue
        tlds, urls = entry
        bases = sorted(
            (u for u in urls if isinstance(u, str) and u.startswith(("https://", "http://"))),
            key=lambda u: not u.startswith("https://"),
        ) if isinstance(urls, list) else []
        for tld in tlds if isinstance(tlds, list) else []:
            if isinstance(tld, str) and bases:
                out[tld.lower()] = bases
    return out


def _read_file() -> tuple[dict[str, list[str]], float]:
    """``(services, age in seconds)`` of the local copy; ``({}, inf)`` when there is none."""
    try:
        age = time.time() - os.path.getmtime(BOOTSTRAP_FILE)
        with open(BOOTSTRAP_FILE, encoding="utf-8") as handle:
            return _parse_bootstrap(json.load(handle)), age
    except (OSError, ValueError):
        return {}, float("inf")


def _download() -> dict[str, list[str]]:
    response = http.get(_SOURCE, BOOTSTRAP_URL, timeout=_TIMEOUT_S)
    if response is None or response.status_code != 200:
        return {}
    try:
        payload = response.json()
    except ValueError:
        return {}
    services = _parse_bootstrap(payload)
    if services:
        try:
            os.makedirs(os.path.dirname(BOOTSTRAP_FILE), exist_ok=True)
            tmp = f"{BOOTSTRAP_FILE}.{os.getpid()}.tmp"
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump(payload, handle)
            os.replace(tmp, BOOTSTRAP_FILE)
        except OSError:
            pass  # kept in memory for this process
    return services


def _bootstrap() -> dict[str, list[str]]:
    """The TLD table: from memory, else the local file, else IANA. A stale copy beats none."""
    global _services, _services_at
    with _lock:
        if _services is not None and time.monotonic() - _services_at < _BOOTSTRAP_TTL_S:
            return _services
        stored, age = _read_file()
        services = stored if stored and age < _BOOTSTRAP_TTL_S else (_download() or stored)
        _services, _services_at = services, time.monotonic()
        return services


def _servers_for(name: str) -> list[str]:
    """RDAP base URLs for the registry of ``name``; empty when its TLD has none."""
    return list(_bootstrap().get(name.rsplit(".", 1)[-1].lower(), []))


# ---------------------------------------------------------------------------
# One RDAP answer -> the record the WHOIS module has always returned
# ---------------------------------------------------------------------------

_FRACTION = re.compile(r"\.(\d+)")


def _iso(value: Any) -> str | None:
    """An RDAP date as naive-UTC ISO text (``2026-01-31T10:00:00``), the WHOIS module's form."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00").replace("z", "+00:00")
    text = _FRACTION.sub(lambda m: "." + m.group(1)[:6].ljust(6, "0"), text, count=1)
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    if moment.tzinfo is not None:
        moment = moment.astimezone(timezone.utc).replace(tzinfo=None)
    return moment.isoformat(timespec="seconds")


def _vcard(entity: dict[str, Any]) -> dict[str, str]:
    """``{fn, org, country}`` from an entity's jCard, without redacted values."""
    out: dict[str, str] = {}
    card = entity.get("vcardArray")
    rows = card[1] if isinstance(card, list) and len(card) == 2 and isinstance(card[1], list) else []
    for row in rows:
        if not (isinstance(row, list) and len(row) >= 4):
            continue
        name, params, value = row[0], row[1], row[3]
        if name in ("fn", "org"):
            text = value[0] if isinstance(value, list) and value else value
            if isinstance(text, str) and text.strip() and "redacted" not in text.lower():
                out.setdefault(str(name), text.strip())
        elif name == "adr":
            country = params.get("cc") if isinstance(params, dict) else None
            if not country and isinstance(value, list) and len(value) >= 7:
                country = value[6]
            if isinstance(country, str) and country.strip() and "redacted" not in country.lower():
                out.setdefault("country", country.strip())
    return out


def to_record(payload: dict[str, Any], server: str = "") -> dict[str, Any]:
    """Map an RDAP domain object onto the WHOIS record's keys."""
    record: dict[str, Any] = {"source": "rdap"}
    if server:
        record["rdap_server"] = urlsplit(server).hostname or server
    name = payload.get("ldhName") or payload.get("unicodeName")
    if isinstance(name, str) and name:
        record["domain_name"] = name.lower().rstrip(".")

    wanted = {"registration": "creation_date", "expiration": "expiration_date", "last changed": "updated_date"}
    for event in payload.get("events") or []:
        if isinstance(event, dict):
            key = wanted.get(str(event.get("eventAction") or "").lower())
            when = _iso(event.get("eventDate"))
            if key and when:
                record.setdefault(key, when)

    for entity in payload.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        roles = [str(r).lower() for r in entity.get("roles") or []]
        card = _vcard(entity)
        if "registrar" in roles:
            registrar = card.get("fn") or card.get("org")
            if registrar:
                record.setdefault("registrar", registrar)
            for public in entity.get("publicIds") or []:
                if isinstance(public, dict) and "iana" in str(public.get("type") or "").lower() and public.get("identifier"):
                    record.setdefault("registrar_iana_id", str(public["identifier"]))
        if "registrant" in roles:
            if card.get("fn"):
                record.setdefault("registrant_name", card["fn"])
            if card.get("org"):
                record.setdefault("org", card["org"])
            if card.get("country"):
                record.setdefault("country", card["country"])

    servers = [
        str(ns["ldhName"]).lower().rstrip(".")
        for ns in payload.get("nameservers") or []
        if isinstance(ns, dict) and ns.get("ldhName")
    ]
    if servers:
        record["name_servers"] = servers
    status = [str(s) for s in payload.get("status") or [] if s]
    if status:
        record["status"] = status
    secure = payload.get("secureDNS")
    if isinstance(secure, dict) and "delegationSigned" in secure:
        record["dnssec"] = "signedDelegation" if secure.get("delegationSigned") else "unsigned"
    return record


# ---------------------------------------------------------------------------
# Lookup
# ---------------------------------------------------------------------------


def lookup_domain(domain: str) -> Any:
    """The registration record of ``domain``, ``None`` (no such name) or :data:`NO_SERVER`.

    Never raises. Asks for the registrable name (``a.b.shop.example`` ->
    ``shop.example``), since that is what a registry holds.
    """
    try:
        if not enabled():
            return NO_SERVER
        name = registered_domain(domain) or domain.strip().lower().rstrip(".")
        if "." not in name:
            return NO_SERVER
        for base in _servers_for(name)[:2]:
            url = f"{base.rstrip('/')}/domain/{quote(name, safe='.-')}"
            response = http.get(_SOURCE, url, timeout=_TIMEOUT_S, headers=_ACCEPT)
            if response is None:
                continue
            if response.status_code == 404:
                return None  # the registry does not hold this name
            if response.status_code != 200:
                continue
            try:
                payload = response.json()
            except ValueError:
                continue
            if isinstance(payload, dict) and (payload.get("ldhName") or payload.get("events")):
                return to_record(payload, base)
        return NO_SERVER
    except Exception:
        return NO_SERVER
