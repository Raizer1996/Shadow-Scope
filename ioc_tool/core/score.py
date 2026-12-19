
import re
from datetime import datetime, timezone

# Per-source trust weights for the composite final risk.
#
# Tiering rationale:
#   Tier 1 (1.0)   — government / vendor-curated ground-truth blocklists.
#                    A hit is a near-confirmed bad indicator.
#   Tier 2 (0.85+) — well-resourced reputation engines & national CVE
#                    databases. High signal, but room for false positives.
#   Tier 3 (0.6-0.7) — community-maintained or single-vendor feeds. Fresh
#                    but noisier; useful as corroborating sources.
#   Tier 4 (<0.6)  — single-signal heuristic detectors or thin-tier APIs.
#                    Treat as soft votes.
#
# Missing entries default to 0.5 in calculate_final_risk().
SOURCE_WEIGHTS: dict[str, float] = {
    # Tier 1 — ground truth
    "KEV":           1.0,    # CISA Known Exploited Vulnerabilities
    "Blocklist":     1.0,    # the user's own blocklist (core/userlists.py)
    "Host":          1.0,    # a URL's host, already a composite: carried over as is
    "Feodo":         1.0,    # abuse.ch botnet C2 IP blocklist
    "SSLBL":         1.0,    # abuse.ch malicious-cert blocklist
    "MalwareBazaar": 0.95,
    "YARAify":       0.85,   # content signatures (YARA / ClamAV) on the file itself
    "URLhaus":       0.95,
    # Tier 2 — well-resourced reputation
    "VirusTotal":    0.9,
    "AbuseIPDB":     0.9,
    "NVD":           0.9,
    "EPSS":          0.85,
    # Tier 3 — community / fresh-but-noisy
    "ThreatFox":     0.7,
    "GreyNoise":     0.7,
    "TOR":           0.5,    # anonymiser, not malware: alone it should read Medium, not High
    "IPQS":          0.7,
    "OTX":           0.7,
    "URLscan":       0.6,
    "WHOIS":         0.6,
    # Tier 4 — single-signal / heuristic
    "Pulsedive":     0.5,
    "Heuristics":    0.5,
    "URL":           0.5,    # structure of the URL itself (core/urlinfo.py)
    "Email":         0.5,    # structure of the address itself (core/urlinfo.py)
    "AbstractAPI":   0.4,
}


def calculate_vt_score(stats):
    """VirusTotal engine verdicts → 0-100, scored on the detection COUNT.

    The old formula was ``malicious / total_engines * 100``. With ~94
    engines in the pool that turns a 5-engine detection into a score of 5,
    which is indistinguishable from clean once it reaches the composite —
    yet 3-5 independent engines flagging a sample is a real signal and
    well past the threshold most SOC playbooks act on.

    ``suspicious`` counts half: engines use it for heuristic-only hits,
    which corroborate but do not confirm.

    - no payload / no engines reporting -> 0
    - >= 20 detections -> 95
    - >=  6 detections -> 85
    - >=  3 detections -> 65
    - >=  1 detection  -> 35
    - clean            -> 0
    """
    if not stats:
        return 0
    try:
        total = sum(v for v in stats.values() if isinstance(v, (int, float)))
        detections = stats.get('malicious', 0) + 0.5 * stats.get('suspicious', 0)
    except TypeError:
        return 0
    if total == 0:
        return 0

    for threshold, value in ((20, 95), (6, 85), (3, 65), (1, 35)):
        if detections >= threshold:
            return value
    return 0

def calculate_abuseipdb_score(data):
    """
    AbuseIPDB score = Abuse IP Confidence Score
    """
    if not data:
        return 0
    return data.get('abuseConfidenceScore', 0)

def calculate_whois_score(creation_date):
    """
    Domain age < 30 days -> 90
    Domain age 30-180 days -> 60
    Domain age > 6 months -> 10
    """
    if not creation_date:
        return 50 # Unknown age risk

    if isinstance(creation_date, list):
        creation_date = creation_date[0]

    if isinstance(creation_date, str):
        try:
            creation_date = datetime.strptime(creation_date, '%Y-%m-%d %H:%M:%S')
        except ValueError:
            try:
                creation_date = datetime.fromisoformat(creation_date)
            except (ValueError, TypeError):
                return 50

    if not isinstance(creation_date, datetime):
        return 50

    # Some registrars return offset-aware datetimes (and ISO strings carrying
    # an offset parse that way), which cannot be subtracted from a naive
    # ``now()`` — that raised TypeError, and because the exception surfaced
    # inside a thread-pooled source it was swallowed by the orchestrator's
    # gather, silently dropping WHOIS *and* the NRD heuristic that reads it.
    # WHOIS dates are UTC by convention, so treat naive input as UTC.
    if creation_date.tzinfo is None:
        creation_date = creation_date.replace(tzinfo=timezone.utc)

    age = (datetime.now(timezone.utc) - creation_date).days

    if age < 30:
        return 90
    elif age <= 180:
        return 60
    else:
        return 10

URLHAUS_RECENT_DAYS = 90
URLHAUS_STALE_DAYS = 365


def _urlhaus_age_days(stamp) -> int | None:
    """Days since a URLhaus timestamp (``2023-09-26 10:46:05 UTC``), or ``None``."""
    if not isinstance(stamp, str) or not stamp.strip():
        return None
    text = stamp.strip().removesuffix("UTC").strip()
    try:
        when = datetime.strptime(text, '%Y-%m-%d %H:%M:%S')
    except ValueError:
        try:
            when = datetime.fromisoformat(text)
        except ValueError:
            return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0, (datetime.now(timezone.utc) - when).days)


def _urlhaus_blocklisted(blacklists) -> bool:
    """True when Spamhaus DBL or SURBL lists the host as bad in its own right.

    ``abused_legit_*`` is the DBL saying the opposite: a legitimate site
    that was abused, which is not a reason to raise the score.
    """
    if not isinstance(blacklists, dict):
        return False
    for verdict in blacklists.values():
        text = str(verdict or "").strip().lower()
        if text and text != "not listed" and not text.startswith("abused_legit"):
            return True
    return False


def _urlhaus_host_score(data: dict, urls: list) -> int:
    """Score a host lookup from what its URLs are doing *now*.

    A host record lists every URL ever reported on that host. One dead URL
    from three years ago on a shared or since-cleaned host used to score 80
    (Critical together with any second source); a host serving malware today
    scored the same. Recency separates them:

    - any URL still online                         -> 95
    - host itself on Spamhaus DBL / SURBL          -> 80
    - newest report within 90 days                 -> 70
    - newest report within a year                  -> 45
    - older                                        -> 25
    - hit with no dated URL to judge               -> 50
    """
    entries = [u for u in urls if isinstance(u, dict)]
    if any(u.get('url_status') == 'online' for u in entries):
        return 95
    if _urlhaus_blocklisted(data.get('blacklists')):
        return 80
    ages = [a for a in (_urlhaus_age_days(u.get('date_added')) for u in entries) if a is not None]
    if not ages:
        return 50
    newest = min(ages)
    if newest <= URLHAUS_RECENT_DAYS:
        return 70
    if newest <= URLHAUS_STALE_DAYS:
        return 45
    return 25


def calculate_urlhaus_score(data):
    """
    URLhaus presence = strong malicious signal, weighed by how current it is.

    URL lookup (``url_status`` at the top level):

    - None / no data -> 0
    - online -> 95
    - offline, reported within 90 days or undated -> 70
    - offline, older -> 50
    - any other hit -> 80

    Host lookup (a ``urls`` list): see :func:`_urlhaus_host_score`.
    """
    if not data:
        return 0
    urls = data.get('urls')
    if isinstance(urls, list):
        return _urlhaus_host_score(data, urls)
    status = data.get('url_status')
    if status == 'online':
        return 95
    if status == 'offline':
        age = _urlhaus_age_days(data.get('date_added'))
        return 50 if age is not None and age > URLHAUS_RECENT_DAYS else 70
    return 80

def calculate_threatfox_score(data: dict | None) -> int:
    """ThreatFox hit signals known-malicious infrastructure.

    Score is bucketed by abuse.ch's own ``confidence_level`` (0–100)
    so we don't second-guess the curator:

    - ``None`` / empty payload -> 0
    - hit with ``confidence_level >= 75`` -> 95
    - hit with ``confidence_level >= 50`` -> 80
    - hit (lower / missing confidence) -> 60
    """
    if not data:
        return 0
    confidence = data.get("confidence_level")
    try:
        confidence_int = int(confidence) if confidence is not None else 0
    except (TypeError, ValueError):
        confidence_int = 0

    if confidence_int >= 75:
        return 95
    if confidence_int >= 50:
        return 80
    return 60


def calculate_malwarebazaar_score(data: dict | None) -> int:
    """MalwareBazaar hit means the hash is a known malicious sample.

    - ``None`` / empty payload -> 0
    - any hit -> 95
    """
    if not data:
        return 0
    return 95


_YARA_MALWARE_NAME = re.compile(
    r"^(malware|ransom|ransomware|apt|trojan|backdoor|stealer|rat|loader|botnet|"
    r"(windows|linux|macos|multi)_(trojan|ransomware|backdoor|infostealer|rootkit|wiper|cryptominer|exploit))[_.]",
    re.IGNORECASE,
)


def calculate_yaraify_score(data: dict | None) -> int:
    """YARAify: what matched the file's content.

    Being *known* to YARAify proves nothing — anyone can submit any file, and
    generic rules (``pe_imphash``, ``with_urls``) fire on clean software. So
    the score follows the kind of match, strongest first:

    - a Malpedia family rule (``win_emotet_auto``)            -> 90
    - a ClamAV signature that is not ``PUA.``                 -> 85
    - a YARA rule named as malware (``MALWARE_…``, ``Windows_Trojan_…``) -> 80
    - only ``PUA.`` ClamAV signatures                         -> 40
    - only other YARA rules                                   -> 20
    - known file, nothing matched / no data                   -> 0
    """
    if not data:
        return 0
    if data.get("families"):
        return 90
    signatures = [s for s in (data.get("clamav") or []) if isinstance(s, str)]
    if any(not s.upper().startswith("PUA.") for s in signatures):
        return 85
    names = [r.get("rule_name", "") for r in (data.get("yara_rules") or []) if isinstance(r, dict)]
    if any(_YARA_MALWARE_NAME.match(n) for n in names):
        return 80
    if signatures:
        return 40
    if names:
        return 20
    return 0


def calculate_structure_score(data: dict | None) -> int:
    """URL / Email structure modules carry their own 0-70 ``score``."""
    try:
        return max(0, min(100, int((data or {}).get("score") or 0)))
    except (TypeError, ValueError):
        return 0


def calculate_greynoise_score(data: dict | None) -> int:
    """GreyNoise: malicious=90, benign/riot=0, unknown=0, none=0.

    Mapping:
    - ``classification == 'malicious'`` -> 90 (known-bad scanner / actor)
    - ``classification == 'suspicious'`` -> 50 (scanning seen, intent unconfirmed)
    - ``classification == 'benign'`` (noise=True or riot=True) -> 0
      (intentional false-positive dampener: known benign scanners +
      Real Internet Observation Trust services pull the average down)
    - ``classification == 'unknown'`` -> 0 (no observation, no signal)
    - missing / ``None`` -> 0
    """
    if not data:
        return 0
    classification = data.get("classification")
    if classification == "malicious":
        return 90
    if classification == "suspicious":
        # GreyNoise added this class for IPs seen scanning without a confirmed
        # malicious tag. It used to fall through to 0 and vanish.
        return 50
    return 0


# OTX ``validation`` sources, as returned by the API. The first set is OTX
# saying the indicator is benign; the second marks very popular hosts, which
# collect pulses by being mentioned everywhere.
_OTX_BENIGN_VALIDATION = frozenset({"whitelist", "false_positive"})
_OTX_POPULAR_VALIDATION = frozenset({"majestic", "alexa", "akamai", "ad_network"})
OTX_POPULAR_CAP = 10


def _otx_validation(data: dict) -> set[str]:
    out: set[str] = set()
    for item in data.get("validation") or []:
        if isinstance(item, dict) and item.get("source"):
            out.add(str(item["source"]).strip().lower())
        elif isinstance(item, str):
            out.add(item.strip().lower())
    return out


def calculate_otx_score(data: dict | None) -> int:
    """AlienVault OTX: reputation first, pulses as a soft vote.

    Pulses are written by anyone. Well-known benign indicators (resolvers,
    CDNs, documentation domains, test files) collect dozens of them by being
    mentioned in guides and target lists, and the free-text ``adversary``
    field of a pulse holds whatever its author typed ("Unknown", "[Unnamed
    group]"). Treating one such pulse as a strong signal scored a
    whitelisted, top-ranked domain 90. So:

    - ``None`` / no data -> 0
    - OTX itself calls it benign (``false_positive``, or ``validation``
      lists ``whitelist`` / ``false_positive``) -> 0
    - only OTX's own computed ``reputation`` is a strong signal:
        reputation < -2                 -> 90
        reputation < 0 and >= 3 pulses  -> 75
        reputation < 0 and >= 1 pulse   -> 50
        reputation < 0, no pulses       -> 25
    - otherwise the pulse count is a soft vote that stays at Low after
      weighting and can never corroborate another source:
        >= 3 pulses, one naming an adversary or malware family -> 50
        >= 10 pulses                                           -> 35
        >= 3 pulses, or any attributed pulse                   -> 25
        >= 1 pulse                                             -> 10
    - a host on a popularity list (``majestic``, ``alexa``, ``akamai``,
      ``ad_network``) is capped at 10 whatever the pulses say.
    """
    if not data:
        return 0

    validation = _otx_validation(data)
    if bool(data.get("false_positive")) or validation & _OTX_BENIGN_VALIDATION:
        return 0

    pulse_info = data.get("pulse_info") or {}
    try:
        pulse_count = int(pulse_info.get("count", 0) or 0)
    except (TypeError, ValueError):
        pulse_count = 0

    try:
        reputation = int(data.get("reputation", 0) or 0)
    except (TypeError, ValueError):
        reputation = 0

    # Walk the first few pulses for attribution: a soft signal, see above.
    attributed = False
    for pulse in (pulse_info.get("pulses") or [])[:10]:
        if isinstance(pulse, dict) and (pulse.get("adversary") or pulse.get("malware_families")):
            attributed = True
            break

    if reputation < -2:
        value = 90
    elif reputation < 0:
        value = 75 if pulse_count >= 3 else 50 if pulse_count >= 1 else 25
    elif attributed and pulse_count >= 3:
        value = 50
    elif pulse_count >= 10:
        value = 35
    elif pulse_count >= 3 or (attributed and pulse_count >= 1):
        value = 25
    elif pulse_count >= 1:
        value = 10
    else:
        value = 0

    if validation & _OTX_POPULAR_VALIDATION:
        value = min(value, OTX_POPULAR_CAP)
    return value


def calculate_urlscan_score(data: dict | None) -> int:
    """URLscan.io historical search → risk signal.

    URLscan indexes URL scans (page visits, redirects, screenshots) and
    surfaces a per-result ``verdicts.overall.malicious`` boolean plus
    tags. Presence of *any* malicious-verdict result is a strong signal.
    Bare presence in the public archive — even without a malicious
    verdict — is a mild signal: public submissions often happen because
    someone was suspicious of the URL.

    Mapping:

    - ``None`` / no data → ``0``
    - ``total == 0`` → ``0`` (we looked and found nothing — neutral)
    - any result with ``verdicts.overall.malicious == True`` → ``90``
    - otherwise (history exists, no malicious verdict) → ``30``
    """
    if not data:
        return 0

    try:
        total = int(data.get("total", 0) or 0)
    except (TypeError, ValueError):
        total = 0
    if total == 0:
        return 0

    results = data.get("results") or []
    for entry in results:
        if not isinstance(entry, dict):
            continue
        verdicts = entry.get("verdicts") or {}
        overall = verdicts.get("overall") or {}
        if overall.get("malicious") is True:
            return 90

    return 30


def calculate_nvd_score(data: dict | None) -> int:
    """Map NVD CVSS v3.1 baseScore (0.0–10.0) onto 0–100 risk.

    Returns 0 when the payload is missing or the CVSS v3.1 metric block
    cannot be located (older CVEs sometimes only carry v2 — we don't
    fall back, the EPSS and KEV signals cover those gaps).
    """
    if not data:
        return 0
    try:
        cvss = data["metrics"]["cvssMetricV31"][0]["cvssData"]["baseScore"]
        return int(round(cvss * 10))
    except (KeyError, IndexError, TypeError):
        return 0


def calculate_epss_score(data: dict | None) -> int:
    """Map EPSS onto 0–100 from the percentile *and* the raw probability.

    EPSS probabilities are tiny by construction — the median CVE sits
    around 0.0005, and 0.03 already puts a CVE near the 90th percentile.
    Scoring ``epss * 100`` alone therefore contributed ~0-3 for almost
    every CVE, so the signal never reached the composite. The percentile
    says how a CVE ranks against the whole catalogue, which is the part
    an analyst actually prioritises on.

    We take the larger of the two mappings so a genuinely high raw
    probability is never dragged down by its bucket:

    - percentile >= 0.99 -> 90
    - percentile >= 0.95 -> 75
    - percentile >= 0.90 -> 60
    - percentile >= 0.70 -> 35
    - plus ``round(epss * 100)`` whenever that is higher
    """
    if not data:
        return 0
    try:
        epss = float(data.get("epss", 0) or 0)
        pct = float(data.get("percentile", 0) or 0)
    except (ValueError, TypeError):
        return 0

    pct_score = 0
    for threshold, value in ((0.99, 90), (0.95, 75), (0.90, 60), (0.70, 35)):
        if pct >= threshold:
            pct_score = value
            break
    return max(int(round(epss * 100)), pct_score)


def calculate_kev_score(data: dict | None) -> int:
    """CISA KEV listing = known-exploited. Hit → 100. Miss/None → 0."""
    if not data:
        return 0
    return 100


def calculate_feodo_score(data: dict | None) -> int:
    """Feodo Tracker hit = live botnet C2. Online status weighs heavier than offline.

    - ``None`` / no data            → 0
    - status == 'offline_24h'+     → 70
    - status == 'online' or other  → 95
    """
    if not data:
        return 0
    status = (data.get("status") or "").lower()
    if "offline" in status:
        return 70
    return 95


def calculate_sslbl_score(data: dict | None) -> int:
    """SSLBL hit = malicious TLS cert. Always a strong signal — score 95."""
    if not data:
        return 0
    return 95


def calculate_crtsh_score(data: dict | None) -> int:
    """crt.sh data is informational by default — used for pivots, not risk-tier.

    We emit a modest score when the issuance count is *very* large (the
    target domain is heavily certificated, which mildly correlates with
    spread-out attacker infrastructure / phishing kits), but in general
    crt.sh is info-only and should not push composite tiers around.
    """
    if not data:
        return 0
    total = int(data.get("total") or 0)
    if total >= 1000:
        return 30
    if total >= 100:
        return 15
    return 0


def calculate_abstract_score(data: dict | None) -> int:
    """AbstractAPI security flags → 0-100. Anonymising or abuser → 70."""
    if not data:
        return 0
    sec = data.get("security") or {}
    if (
        sec.get("is_vpn")
        or sec.get("is_proxy")
        or sec.get("is_tor")
        or sec.get("is_relay")
        or sec.get("is_anonymous")
        or sec.get("is_abuse")
    ):
        return 70
    return 0


def calculate_asn_score(data: dict | None) -> int:
    """ASN enrichment is info-only — we always return 0 so it appears in
    the result without pushing the composite tier. Analysts read the
    ``country_code`` / ``description_short`` / ``abuse_contacts`` fields
    directly. Future work could derive a reputation score from a known-
    bad-ASN list (Spamhaus DROP, etc.) but that's a separate feed."""
    return 0


def calculate_pdns_score(data: dict | None) -> int:
    """Passive DNS enrichment is info-only — first-seen / last-seen /
    record-count are context for the analyst, not a malicious signal.

    A brand-new IP (age_days < 7) hinting at NRD-like risk would be
    appealing, but the precedent in this codebase is that *IP* age
    isn't scored (NRD is domain-only). Until we wire a dedicated IP-age
    heuristic with an empirical threshold, this stays a hard 0 so the
    composite tier isn't pushed around by what is really just metadata.
    The data still surfaces in CLI / dashboard via the info-only path
    in :mod:`ioc_tool.core.enrich`.
    """
    return 0


def calculate_pulsedive_score(data: dict | None) -> int:
    """Map Pulsedive's ``risk`` string into our 0–100 scale.

    Pulsedive uses a coarse tier rather than a numeric score. We map:

    - ``critical`` → 95
    - ``high``     → 80
    - ``medium``   → 55
    - ``low``      → 25
    - ``none`` / ``unknown`` / missing → 0
    """
    if not data:
        return 0
    risk = str(data.get("risk") or "").strip().lower()
    return {
        "critical": 95,
        "high": 80,
        "medium": 55,
        "low": 25,
    }.get(risk, 0)


RISK_TIERS = (
    (80, "Critical"),
    (60, "High"),
    (40, "Medium"),
    (20, "Low"),
)


UNKNOWN_TIER = "Unknown"

# Modules that describe an indicator without anyone vouching for or against
# it: its own structure, its registration, and context-only lookups. Every
# other module is an *opinion*: a party that has a record of the indicator.
DESCRIPTIVE_MODULES = frozenset({
    "URL", "Email", "Heuristics", "WHOIS", "Allowlist",
    "Shodan", "IPinfo", "Censys", "rDNS", "PDNS", "ASN", "crt.sh",
})


def count_opinions(modules) -> int:
    """How many reputation sources have a record of the indicator.

    A source that answers "never seen it" is dropped from ``modules`` by the
    orchestrator, so presence means "known to this source", whatever the
    score. ``Host`` (a URL's host) counts when the host itself has opinions.
    """
    if not isinstance(modules, dict):
        return 0
    total = 0
    for name, entry in modules.items():
        if name in DESCRIPTIVE_MODULES or not isinstance(entry, dict):
            continue
        if name == "Host":
            data = entry.get("data")
            try:
                known = int((data or {}).get("opinions") or 0) if isinstance(data, dict) else 0
            except (TypeError, ValueError):
                known = 0
            total += 1 if known > 0 else 0
            continue
        total += 1
    return total


def risk_tier(score, opinions=None):
    """Map a 0-100 composite score to its tier label.

    Single source of truth for Unknown / Safe / Low / Medium / High /
    Critical — the table in ``docs/ARCHITECTURE.md``. Every surface (CLI
    table, ``show``, ``--json``/``--csv``/``--stix``/``--md``, LLM prompt,
    dashboard ``window.RECORD_TIER``) must derive its label from here so
    one IOC never reads as "Medium" in one place and "High" in another.

    ``opinions`` is the number of reputation sources that have a record of
    the indicator (:func:`count_opinions`). With ``opinions == 0`` a score
    below the Low floor reads **Unknown**, not Safe: nobody vouched for it,
    nobody was asked successfully, or nobody has seen it. Evidence from the
    indicator's own structure still raises the tier as before.
    ``opinions=None`` (not known, e.g. a bare number) keeps the plain
    score-to-tier mapping. Safe-by-default on ``None`` / non-numeric input.
    """
    try:
        s = int(score)
    except (TypeError, ValueError):
        return UNKNOWN_TIER if opinions == 0 else "Safe"
    for floor, label in RISK_TIERS:
        if s >= floor:
            return label
    return UNKNOWN_TIER if opinions == 0 else "Safe"


def result_tier(result) -> str:
    """Tier label for a whole enrichment result.

    Uses the result's own ``opinions`` when present, else counts them from
    ``modules``. An allowlisted result was deliberately not looked up and
    reads Safe.
    """
    if not isinstance(result, dict):
        return "Safe"
    final = result.get("final_score")
    if result.get("allowlisted"):
        return risk_tier(final)
    opinions = result.get("opinions")
    if not isinstance(opinions, int) or isinstance(opinions, bool):
        modules = result.get("modules")
        opinions = count_opinions(modules) if isinstance(modules, dict) else None
    return risk_tier(final, opinions)


SCORE_VERSION = 2

# A source "corroborates" when its weighted score reaches this value; two or
# more corroborating sources add the bonus. Keeps a single noisy provider
# from reaching Critical on its own while rewarding independent agreement.
CORROBORATION_THRESHOLD = 50
CORROBORATION_BONUS = 10


def calculate_final_risk(named_scores):
    """Composite 0-100 risk — **score v2: strongest weighted signal + corroboration**.

    v1 was a weighted *mean* over every source that returned anything, so
    "looked and found nothing" counted as a 0 vote at full weight: a Tor exit
    with AbuseIPDB 100 and Pulsedive 95 averaged out to 57 "Medium", and a
    Feodo-listed live C2 next to seven quiet sources scored 14 "Safe".
    Threat intel does not average — one confirmed blocklist hit is enough.

    v2::

        weighted_i = score_i * SOURCE_WEIGHTS[name_i]         (default 0.5)
        final      = max(weighted_i)
                   + CORROBORATION_BONUS if >= 2 sources have weighted_i >= CORROBORATION_THRESHOLD
        clamped to 0-100, half-up rounding

    Properties: monotone (more evidence never lowers the score), zeros and
    missing sources are neutral, ground-truth lists (weight ~1.0, score 95-100)
    land in Critical alone, a single tier-4 source caps at Low, and two
    independent strong sources push into Critical.

    Accepts ``(source_name, score)`` tuples or bare numbers (legacy callers;
    default weight). Non-numeric scores are skipped. Empty → 0.
    """
    if not named_scores:
        return 0
    best = 0.0
    corroborating = 0
    for item in named_scores:
        if isinstance(item, tuple) and len(item) == 2:
            name, score_val = item
            weight = SOURCE_WEIGHTS.get(name, 0.5)
        else:
            score_val = item
            weight = 0.5
        try:
            weighted = weight * float(score_val)
        except (TypeError, ValueError):
            continue
        if weighted > best:
            best = weighted
        if weighted >= CORROBORATION_THRESHOLD:
            corroborating += 1
    if best <= 0:
        return 0
    final = best + (CORROBORATION_BONUS if corroborating >= 2 else 0)
    return int(min(100.0, final) + 0.5)
