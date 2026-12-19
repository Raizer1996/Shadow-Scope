"""abuse.ch URLhaus enrichment client.

URLhaus is a free, community-maintained database of malicious URLs
(phishing, malware drops, C2 panels). No API key required.

API docs: https://urlhaus-api.abuse.ch/

Two POST endpoints are supported:
- ``/v1/url/`` — body ``url=<full-url>`` — looks up a specific URL
- ``/v1/host/`` — body ``host=<domain-or-ip>`` — looks up a host's URL history

Both helpers follow the project convention: API failures return ``None``
and never raise. A successful HTTP 200 with ``query_status != "ok"``
(typically ``no_results``) is also treated as a miss → ``None``.

When the API does not answer at all (no Auth-Key, rate limit, timeout,
an error status) the helpers read the local copy of the URLhaus dump
instead (``core.feeds``), if there is one. An API that answered "no
results" is believed: the dump holds 30 days, the API everything.
"""

from __future__ import annotations

from ..core import feeds, http
from . import _abusech

BASE_URL = "https://urlhaus-api.abuse.ch/v1"
TIMEOUT = 10  # seconds — preserve original tuned override

# Per-source bucket — abuse.ch is generous; per-IOC lookups are cheap.
_SOURCE = "urlhaus"


def _query(endpoint: str, field: str, value: str) -> tuple[dict | None, bool]:
    """Ask the query API. ``(payload or None, answered)``.

    ``answered`` is False when nothing usable came back (no key, no
    response, an error status, a body that is not JSON): the caller may
    then turn to the local feed. A hit and a "no results" both count as
    answered.
    """
    if not _abusech.configured():
        return None, False  # abuse.ch answers 401 without an Auth-Key; skip the round-trip
    response = http.post(
        _SOURCE,
        f"{BASE_URL}/{endpoint}/",
        data={field: value},
        headers=_abusech.auth_headers(),
        timeout=TIMEOUT,
    )
    if response is None or response.status_code != 200:
        return None, False
    try:
        payload = response.json()
    except ValueError:
        return None, False
    if not isinstance(payload, dict):
        return None, False
    if payload.get("query_status") != "ok":
        return None, True
    return payload, True


def enrich_url(value: str) -> dict | None:
    """Look up a URL in URLhaus.

    Returns the parsed response dict on a hit (``query_status == "ok"``),
    or ``None`` on no-hit / network error / non-200 status. Falls back to
    the local feed when the API did not answer.
    """
    payload, answered = _query("url", "url", value)
    if answered:
        return payload
    return feeds.urlhaus_url(value)


def enrich_host(value: str) -> dict | None:
    """Look up a domain or IP host in URLhaus.

    Returns the response dict (typically including ``url_count`` and a
    ``urls`` array of historical malicious URLs) on a hit, or ``None``
    on no-hit / error. Falls back to the local feed when the API did not
    answer.
    """
    payload, answered = _query("host", "host", value)
    if answered:
        return payload
    return feeds.urlhaus_host(value)
