"""Local heuristics — score-bumping signals derived without external API calls.

Each heuristic consumes data already gathered by the enrichment pipeline
(WHOIS, the IOC string itself, env-configured watchlists) and returns a
structured ``dict`` plus an integer ``score`` in ``[0, 100]``. The
orchestrator (:func:`ioc_tool.core.enrich.enrich_ioc_async`) bundles the
active heuristics under a single ``Heuristics`` pseudo-module so they
appear alongside real sources in the output.

Heuristics are intentionally cheap (no I/O after the initial enrichment
batch finishes) and deterministic — useful both as risk amplifiers and
as analyst hints. Each function returns ``None`` when it has no signal
(e.g. NRD with no WHOIS creation date) so the orchestrator can skip the
entry silently.
"""

from __future__ import annotations

import math
import os
from collections import Counter
from datetime import datetime, timezone
from typing import Any

# Visually-confusable character pairs. Lookalike attacks substitute these
# to register near-identical-looking domains (paypa1.com, rnicrosoft.com,
# arnazon.com). Each entry maps a substring → the "canonical" character
# it impersonates. Applied symmetrically when computing edit distance so
# 'rn' ↔ 'm' costs 0, not 2.
_CONFUSABLES = {
    "rn": "m",   # rnicrosoft → microsoft
    "vv": "w",   # vvalmart → walmart
    "cl": "d",   # not common, but appears
    "ii": "u",
    "nn": "m",
    "1": "l",    # paypa1 → paypal
    "0": "o",    # g00gle → google
    "5": "s",
    "3": "e",
    "4": "a",
    "7": "t",
    "8": "b",
}

# We use a "fraction of common bigrams" approach rather than per-bigram
# log-probabilities — robust to table size and matches the analyst's
# mental model ("does this look like English?"). The set below is the
# ~200 most-frequent English bigrams; anything outside it is treated as
# unusual. Source: Norvig's word-frequency corpus, top-200 by count.
_COMMON_ENGLISH_BIGRAMS = frozenset({
    "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es",
    "or", "te", "of", "ed", "is", "it", "al", "ar", "st", "to", "nt", "ng",
    "se", "ha", "as", "ou", "io", "le", "ve", "co", "me", "de", "hi", "ri",
    "ro", "ic", "ne", "ea", "ra", "ce", "li", "ch", "ll", "be", "ma", "si",
    "om", "ur", "ca", "el", "ta", "la", "ns", "di", "fo", "ho", "pe", "ec",
    "pr", "no", "ct", "us", "ac", "ot", "il", "tr", "ly", "nc", "et", "ut",
    "ss", "so", "rs", "un", "lo", "wa", "ge", "ie", "wh", "ee", "wi", "em",
    "ad", "ol", "rt", "po", "we", "na", "ul", "ni", "ts", "mo", "ow", "pa",
    "im", "mi", "ai", "sh", "ir", "su", "id", "os", "ia", "am", "fi", "ci",
    "vi", "pl", "ig", "tu", "ev", "ld", "ry", "mp", "fe", "bl", "ab", "gh",
    "ty", "op", "wo", "sa", "ay", "ex", "ke", "fr", "oo", "av", "ag", "if",
    "ap", "gr", "od", "bo", "sp", "rd", "do", "uc", "bu", "ei", "ov", "by",
    "rm", "ep", "tt", "oc", "fa", "ef", "cu", "rn", "sc", "gi", "da", "yo",
    "cr", "cl", "du", "ga", "qu", "ue", "ff", "ba", "ey", "ls", "va", "um",
    "pp", "ua", "up", "lu", "go", "ht", "ru", "ug", "ds", "lt", "pi", "rc",
    "rr", "eg", "au", "ck", "ew", "mu", "br", "bi", "pt", "ak", "pu", "ui",
    "rg", "ib", "tl", "ny", "ki", "rk", "ys", "ob", "mm", "fu", "ph", "og",
    "ju", "sm", "lk", "ws", "ks", "ft",
})

# ---------------------------------------------------------------------------
# NRD — Newly Registered Domain
# ---------------------------------------------------------------------------
#
# Domains < 30 days old are heavily abused for phishing and C2: most
# malicious infrastructure is registered within hours or days of the
# campaign that uses it. We piggyback on the WHOIS source's already-
# fetched ``creation_date`` rather than making a second lookup.
#
# Score mapping:
#   age < 7   → 95   (extremely fresh — strong signal)
#   age < 30  → 75   (newly registered — classic NRD bucket)
#   age < 90  → 40   (recent — mild signal, often abused but also legit)
#   age >= 90 → 0    (mature — no signal)


def nrd_check(creation_date: Any) -> dict | None:
    """Compute an NRD score from a WHOIS ``creation_date`` value.

    Accepts the same shapes the WHOIS module produces:
    :class:`datetime`, ISO-format ``str``, or a list of either (registrars
    occasionally return multiple). Returns ``None`` when no usable date is
    available — caller should treat that as "no signal" and skip the entry.
    """
    parsed = _coerce_to_datetime(creation_date)
    if parsed is None:
        return None

    age_days = (datetime.now(timezone.utc) - parsed).days
    if age_days < 0:
        # Future-dated creation? Treat as unparseable rather than crashing.
        return None

    if age_days < 7:
        score = 95
        bucket = "fresh"
    elif age_days < 30:
        score = 75
        bucket = "nrd"
    elif age_days < 90:
        score = 40
        bucket = "recent"
    else:
        score = 0
        bucket = "mature"

    return {
        "score": score,
        "age_days": age_days,
        "bucket": bucket,
        "created": parsed.date().isoformat(),
    }


def _coerce_to_datetime(value: Any) -> datetime | None:
    """Best-effort conversion of WHOIS creation_date variants → datetime.

    Always returns a timezone-aware (UTC) datetime so callers can subtract
    it from ``datetime.now(timezone.utc)``. Registrars sometimes hand back
    offset-aware values; mixing those with a naive ``now()`` raised
    TypeError, which the orchestrator swallowed — losing the NRD signal
    entirely. Naive input is assumed UTC, the WHOIS convention.
    """
    if value is None:
        return None
    if isinstance(value, list):
        if not value:
            return None
        value = value[0]
    parsed: datetime | None = None
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
            try:
                parsed = datetime.strptime(value, fmt)
                break
            except ValueError:
                continue
        if parsed is None:
            try:
                parsed = datetime.fromisoformat(value)
            except ValueError:
                return None
    if parsed is None:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# DGA — Domain Generation Algorithm detection
# ---------------------------------------------------------------------------
#
# Algorithmically-generated domains (Conficker, Necurs, CryptoLocker,
# many modern banking trojans) look like "kq3v9z7hxnt8" — high entropy,
# improbable letter pairs, long consonant runs. We combine three cheap
# signals on the *registrable label* (the bit before the eTLD):
#
#   1. Shannon entropy of the characters (higher = more random)
#   2. Average -log10 bigram probability (higher = more improbable)
#   3. Longest run of consonants in a row (DGA strings cluster consonants)
#
# Each signal maps to a 0–100 sub-score; the final DGA score is their
# weighted average. Short labels (< 7 chars) are skipped — too little
# signal, too many legitimate short names.


def _entropy_score(label: str) -> float:
    """Shannon entropy mapped to 0-100. ``log` -> ~1.6, random 12-char -> ~3.5."""
    if not label:
        return 0.0
    counts = Counter(label)
    total = len(label)
    entropy = -sum((c / total) * math.log2(c / total) for c in counts.values())
    # Empirical bands: < 2.5 = English-like, 3.0 = mixed, > 3.5 = random
    return max(0.0, min(100.0, (entropy - 2.5) * 100.0))


def _bigram_score(label: str) -> float:
    """Fraction-of-uncommon-bigrams mapped to 0-100.

    English-like labels hit > 60% common bigrams; DGA-style labels hit
    < 20%. We map the ``uncommon_fraction`` linearly: 0.40 → 0, 0.90 → 100.
    """
    if len(label) < 2:
        return 0.0
    pairs = [label[i:i + 2] for i in range(len(label) - 1)]
    uncommon = sum(1 for p in pairs if p not in _COMMON_ENGLISH_BIGRAMS)
    fraction = uncommon / len(pairs)
    return max(0.0, min(100.0, (fraction - 0.40) * 200.0))


def _consonant_run_score(label: str) -> float:
    """Longest run of consonants → 0-100. Legit English rarely exceeds 4."""
    vowels = set("aeiouy")
    longest = current = 0
    for ch in label.lower():
        if ch.isalpha() and ch not in vowels:
            current += 1
            longest = max(longest, current)
        else:
            current = 0
    # 4 → 0, 7+ → 100, linear in between.
    return max(0.0, min(100.0, (longest - 4) * 33.0))


def _extract_label(domain: str) -> str:
    """Pull the registrable label from a domain — the part before the eTLD.

    We deliberately use a naïve "second-to-last dot-separated chunk" rule
    instead of dragging in `tldextract`. Compound TLDs (``.co.uk``) might
    misclassify, but the score is a soft signal so a small false-positive
    rate is acceptable in exchange for zero new dependencies.
    """
    cleaned = domain.strip().lower().rstrip(".")
    parts = [p for p in cleaned.split(".") if p]
    if len(parts) < 2:
        return cleaned
    return parts[-2]


def dga_check(domain: str) -> dict | None:
    """Score a domain on DGA-ness. Returns ``None`` for inputs too short to score.

    Output:
        {"score": int 0-100, "label": str, "entropy": float,
         "bigram_improbability": float, "longest_consonant_run": int}

    Score weighting: entropy 35%, bigram 50%, consonant-run 15%. Bigram
    carries the most weight because it best discriminates English from
    random — entropy alone false-positives on long-but-pronounceable
    names like "cloudinfrastructure".
    """
    label = _extract_label(domain)
    if len(label) < 7:
        return None

    entropy = _entropy_score(label)
    bigram = _bigram_score(label)
    crun = _consonant_run_score(label)

    composite = int(round(0.35 * entropy + 0.50 * bigram + 0.15 * crun))

    # Longest consonant run for the analyst-facing field.
    vowels = set("aeiouy")
    longest_run = current = 0
    for ch in label:
        if ch.isalpha() and ch not in vowels:
            current += 1
            longest_run = max(longest_run, current)
        else:
            current = 0

    return {
        "score": composite,
        "label": label,
        "entropy": round(_shannon(label), 3),
        "bigram_improbability": round(_avg_bigram(label), 3),
        "longest_consonant_run": longest_run,
    }


def _shannon(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _avg_bigram(s: str) -> float:
    """Return the fraction of uncommon bigrams (0.0 = all English, 1.0 = none)."""
    if len(s) < 2:
        return 0.0
    pairs = [s[i:i + 2] for i in range(len(s) - 1)]
    uncommon = sum(1 for p in pairs if p not in _COMMON_ENGLISH_BIGRAMS)
    return uncommon / len(pairs)


# ---------------------------------------------------------------------------
# IDN / punycode — homograph attack detection
# ---------------------------------------------------------------------------
#
# Internationalised Domain Names (IDN) can encode non-ASCII characters
# via "punycode" (RFC 3492): ``xn--80akhbyknj4f.com`` → ``испытание.com``.
# Attackers exploit this by registering visually-confusable names — the
# canonical example is Cyrillic 'а' (U+0430) standing in for Latin 'a'
# in ``аpple.com``, which is browser-rendered identical to ``apple.com``.
#
# We score on three escalating signals:
#   1. Raw domain contains ``xn--`` (punycode-encoded)            → 70
#   2. Decoded form has only non-ASCII letters (legit IDN)         → 50
#   3. Mix of ASCII Latin + non-ASCII confusable letters (script   → 90
#      mixing — the classic homograph attack)
#
# We deliberately use ``encodings.idna`` from the stdlib rather than the
# third-party ``idna`` package. Stdlib can't fully roundtrip everything
# (some emoji-style labels fail), but it's free of dependencies and
# correctly handles the ASCII-confusable subset that matters here.


def _has_mixed_script(s: str) -> bool:
    """True when the string contains both ASCII Latin letters and non-ASCII letters.

    Catches the homograph-attack pattern: a label that mixes Latin 'pa' with
    Cyrillic 'а' to impersonate "paypal". A label that's entirely in one
    script (full Cyrillic, full Greek, full Latin) is *not* a homograph
    even if non-ASCII — it could be a legitimate international name.
    """
    has_ascii_alpha = any(c.isascii() and c.isalpha() for c in s)
    has_non_ascii_alpha = any((not c.isascii()) and c.isalpha() for c in s)
    return has_ascii_alpha and has_non_ascii_alpha


def idn_check(domain: str) -> dict | None:
    """Detect IDN-encoded / unicode-bearing domains and flag homograph risks.

    Returns ``None`` for pure ASCII inputs (vast majority). For any
    domain containing ``xn--`` punycode-encoded labels or non-ASCII
    characters, returns a dict describing both forms plus a mixed-script
    flag. Decoding failures degrade gracefully — we still flag, just
    without the unicode rendering.
    """
    raw = domain.strip().lower().rstrip(".")
    if not raw:
        return None

    has_punycode = "xn--" in raw
    has_non_ascii = any(ord(c) > 127 for c in raw)

    if not has_punycode and not has_non_ascii:
        return None

    decoded: str | None = raw
    if has_punycode:
        try:
            decoded = raw.encode("ascii").decode("idna")
        except (UnicodeError, UnicodeDecodeError):
            decoded = None

    # Mixed-script check on the *registrable label only* — including the
    # Latin TLD would false-positive on every legitimate Cyrillic/Greek
    # IDN (e.g. ``испытание.com`` would otherwise look "mixed").
    mixed = False
    if decoded:
        label = _extract_label(decoded)
        mixed = _has_mixed_script(label)

    if mixed:
        score = 90  # homograph — most dangerous bucket
    elif has_punycode:
        score = 70  # punycode-encoded — suspicious by default
    else:
        score = 50  # raw non-ASCII — likely legit IDN, mild flag

    return {
        "score": score,
        "raw": raw,
        "ascii": raw if has_punycode else None,
        "unicode": decoded,
        "mixed_script": mixed,
    }


# ---------------------------------------------------------------------------
# Typosquat / homograph detection
# ---------------------------------------------------------------------------
#
# Attackers register lookalikes of trusted org domains for phishing or
# credential capture (paypa1.com for paypal.com, rnicrosoft.com for
# microsoft.com, g00gle.com for google.com). We detect by comparing the
# registrable label against a watchlist (env-configured) under a
# **confusable-aware Damerau-Levenshtein** distance: visually-similar
# substitutions ('rn'→'m', '1'→'l', '0'→'o') cost 0, real edits cost 1.
#
# A label is flagged when it is within distance 2 of any watchlist entry
# AND is not identical (we don't flag the brand on its own domain). The
# match also includes the longest visual-substitution that fired so
# analysts can see *why* it was flagged.


def _canonicalise(s: str) -> str:
    """Apply confusable substitutions so visual lookalikes collapse to one shape."""
    out = s.lower()
    for substr, canon in _CONFUSABLES.items():
        out = out.replace(substr, canon)
    return out


def _damerau_levenshtein(a: str, b: str) -> int:
    """Classic Damerau-Levenshtein edit distance (insert / delete / sub / transpose)."""
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la
    # Two-row DP — we only need the previous two rows for the transpose check.
    prev2 = [0] * (lb + 1)
    prev = list(range(lb + 1))
    cur = [0] * (lb + 1)
    for i in range(1, la + 1):
        cur[0] = i
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(
                prev[j] + 1,           # deletion
                cur[j - 1] + 1,        # insertion
                prev[j - 1] + cost,    # substitution
            )
            if (
                i > 1 and j > 1
                and a[i - 1] == b[j - 2]
                and a[i - 2] == b[j - 1]
            ):
                cur[j] = min(cur[j], prev2[j - 2] + cost)
        prev2, prev, cur = prev, cur[:], prev2
    return prev[lb]


def _confusable_distance(a: str, b: str) -> int:
    """DLD between the confusable-canonicalised forms of two strings."""
    return _damerau_levenshtein(_canonicalise(a), _canonicalise(b))


def _detected_confusables(label: str, brand: str) -> list[str]:
    """Return any confusable substitutions present in ``label`` that map toward ``brand``."""
    hits = []
    for substr, canon in _CONFUSABLES.items():
        if substr in label.lower() and canon in brand.lower():
            hits.append(f"{substr}→{canon}")
    return hits


def _watchlist() -> list[str]:
    """Read ``WATCHLIST_DOMAINS`` env var → list of lowercase eTLD+1 labels.

    Format: comma-separated domains. We strip the eTLD (last dot-segment)
    and keep only the registrable label, since that's what attackers
    impersonate. ``""`` / unset → empty list (heuristic skipped).
    """
    raw = os.getenv("WATCHLIST_DOMAINS", "").strip()
    if not raw:
        return []
    out = []
    for entry in raw.split(","):
        cleaned = entry.strip().lower().rstrip(".")
        if not cleaned:
            continue
        label = _extract_label(cleaned)
        if label and label not in out:
            out.append(label)
    return out


# ---------------------------------------------------------------------------
# TLD reputation — bump score when the domain sits on an abuse-heavy TLD
# ---------------------------------------------------------------------------
#
# Buckets derived from public abuse-rate reports (Spamhaus "Most Abused TLDs",
# Interisle Phishing Landscape, abuse.ch URLhaus stats). The "high" tier is
# TLDs that show abuse rates above the ~30% threshold across multiple feeds;
# the "medium" tier is consistently above background but mixed with legit
# usage. Anything not listed scores None — neutral.
#
# Score is intentionally a soft signal: 60 / 30 / None — strong enough to
# bump the composite but not enough to flip a clean IOC to malicious on its
# own. Pairs well with NRD + DGA — a fresh .xyz with random label is a
# near-certain campaign domain.

_SUSPICIOUS_TLDS_HIGH = frozenset({
    # 2023 ICANN gTLDs widely abused for phishing / malware
    "zip", "mov", "top", "xyz", "surf", "click", "link", "quest",
    "country", "stream", "cyou", "sbs", "cfd", "lol", "icu", "gdn",
    # Cheap / free ccTLDs (Freenom-era + survivors)
    "pw", "tk", "ml", "ga", "cf", "gq",
    # Spamhaus chronic offenders
    "work", "review", "date", "men", "download", "loan", "racing",
    "live", "party", "trade", "webcam", "accountant", "faith",
    "science", "cricket",
})
_SUSPICIOUS_TLDS_MED = frozenset({
    "info", "biz", "online", "site", "website", "space", "fun",
    "rest", "uno", "store", "tech", "cam", "monster", "bar", "buzz",
})


def _extract_tld(domain: str) -> str:
    cleaned = domain.strip().lower().rstrip(".")
    parts = [p for p in cleaned.split(".") if p]
    if not parts:
        return ""
    return parts[-1]


def tld_check(domain: str) -> dict | None:
    """Score the domain by its TLD's historical abuse rate.

    Returns ``None`` when the TLD is not in either suspicious bucket
    (the common case — most domains live on neutral TLDs).

    Score mapping:
        high   → 60   (.zip / .top / .xyz / .tk / .surf / etc.)
        medium → 30   (.info / .biz / .online / .site / etc.)
    """
    tld = _extract_tld(domain)
    if not tld:
        return None
    if tld in _SUSPICIOUS_TLDS_HIGH:
        return {"score": 60, "tld": tld, "tier": "high"}
    if tld in _SUSPICIOUS_TLDS_MED:
        return {"score": 30, "tld": tld, "tier": "medium"}
    return None


# ---------------------------------------------------------------------------
# Built-in brand list
# ---------------------------------------------------------------------------
#
# ``WATCHLIST_DOMAINS`` is empty on a fresh install, so the look-alike check
# never ran: ``secure-paypa1-login`` matched nothing. These are the names
# phishing kits impersonate most. The list is only ever compared against a
# domain that is already being checked; it never causes a lookup.
#
# The rules are stricter than for the user's own watchlist, because nobody
# vetted these names against the user's traffic and many are ordinary words:
#
#   * a visual substitution of a brand (paypa1, rnicrosoft, g00gle)   -> 95
#   * one edit away from a brand of 8+ letters (facebok, linkedln)    -> 60
#   * the brand itself next to a credential word (apple-id-verify)    -> 60
#
# Plain typos of short brands are not flagged: "goggle", "paypay", "stream",
# "finance" and "discard" are one edit from a brand and perfectly ordinary.
# Generic words that happen to be brands (booking, visa, ups, ledger,
# proton) are left out: next to "support" or "account" they describe half
# the web. ``WATCHLIST_BUILTIN=0`` turns the list off.
_BUILTIN_BRANDS: frozenset[str] = frozenset({
    # mail, identity, productivity
    "microsoft", "office365", "outlook", "onedrive", "sharepoint", "google", "gmail",
    "youtube", "apple", "icloud", "yahoo", "protonmail", "dropbox", "adobe", "docusign",
    "okta", "zoom", "slack", "salesforce", "github", "gitlab",
    # shopping, media, social
    "amazon", "ebay", "walmart", "aliexpress", "alibaba", "netflix", "spotify",
    "facebook", "instagram", "whatsapp", "linkedin", "twitter", "tiktok", "telegram",
    "discord", "snapchat", "steam", "steamcommunity", "roblox", "airbnb",
    # payments, banks, crypto
    "paypal", "venmo", "cashapp", "stripe", "revolut", "mastercard", "americanexpress",
    "chase", "wellsfargo", "bankofamerica", "citibank", "hsbc", "barclays", "santander",
    "coinbase", "binance", "metamask", "kraken", "blockchain", "trustwallet", "opensea",
    # delivery
    "dhl", "fedex", "usps", "royalmail",
})

# Words that turn "<brand>-<word>" into a credential or payment lure.
_CREDENTIAL_WORDS: frozenset[str] = frozenset({
    "login", "logon", "signin", "signon", "sso", "auth", "authenticate", "authentication",
    "secure", "security", "verify", "verification", "validate", "confirm", "confirmation",
    "account", "accounts", "password", "recover", "recovery", "unlock", "suspended", "limited",
    "billing", "payment", "payments", "invoice", "refund", "wallet", "support", "helpdesk",
    "service", "update", "alert", "webmail", "2fa", "mfa", "id",
})

_BUILTIN_CONFUSABLE_MIN_LEN = 5    # brand length for a visual-substitution match
_BUILTIN_TYPO_MIN_LEN = 8          # brand length for a one-edit match


def _builtin_enabled() -> bool:
    """``WATCHLIST_BUILTIN=0`` turns the built-in brand list off (default on)."""
    return os.getenv("WATCHLIST_BUILTIN", "1").strip().lower() not in {"0", "false", "no", "off"}


def _builtin_token_hit(token: str, others: list[str]) -> tuple[int, str, str, int, int, list[str]] | None:
    """Best built-in match for one hyphen-separated token of a label.

    Returns ``(score, kind, brand, distance, raw_distance, confusables)``.
    """
    best: tuple[int, str, str, int, int, list[str]] | None = None

    def offer(candidate: tuple[int, str, str, int, int, list[str]]) -> None:
        nonlocal best
        # Higher score first, then the longer brand: the more specific match.
        if best is None or (candidate[0], len(candidate[2])) > (best[0], len(best[2])):
            best = candidate

    lure = any(other in _CREDENTIAL_WORDS for other in others)
    for brand in _BUILTIN_BRANDS:
        if token == brand:
            if lure:
                offer((60, "combo", brand, 0, 0, []))
            continue
        if len(brand) >= _BUILTIN_CONFUSABLE_MIN_LEN:
            for word in _CREDENTIAL_WORDS:
                if len(word) >= 4 and token in (brand + word, word + brand):
                    offer((60, "combo", brand, 0, 0, []))
                    break
        if abs(len(token) - len(brand)) > 2:
            continue
        raw_d = _damerau_levenshtein(token, brand)
        if raw_d == 0:
            continue
        if len(brand) >= _BUILTIN_CONFUSABLE_MIN_LEN and _confusable_distance(token, brand) == 0:
            confusables = _detected_confusables(token, brand)
            if confusables:
                offer((95, "confusable", brand, 0, raw_d, confusables))
                continue
        if raw_d == 1 and len(brand) >= _BUILTIN_TYPO_MIN_LEN:
            offer((60, "typo", brand, 1, 1, []))
    return best


def _builtin_check(label: str) -> dict | None:
    """Compare a registrable label, and each hyphen-separated part of it, to the built-in brands."""
    label = label.lower()
    if len(label) < 4 or label in _BUILTIN_BRANDS:
        return None  # the brand on its own label, whatever the TLD, is not a look-alike
    tokens = [t for t in label.split("-") if t]
    best: tuple[int, str, str, int, int, list[str]] | None = None
    best_token = ""
    for index, token in enumerate(tokens):
        hit = _builtin_token_hit(token, tokens[:index] + tokens[index + 1:])
        if hit is not None and (best is None or (hit[0], len(hit[2])) > (best[0], len(best[2]))):
            best, best_token = hit, token
    if best is None:
        return None
    score, kind, brand, distance, raw_d, confusables = best
    return {
        "score": score,
        "label": label,
        "match": brand,
        "distance": distance,
        "raw_distance": raw_d,
        "confusables": confusables,
        "kind": kind,
        "token": best_token,
        "source": "builtin",
    }


def typosquat_check(domain: str, watchlist: list[str] | None = None) -> dict | None:
    """Flag the domain when its label imitates a brand.

    With an explicit ``watchlist`` only that list is used. Without one the
    user's ``WATCHLIST_DOMAINS`` is checked with the rules below, and the
    built-in brand list with its own stricter rules (see
    ``_BUILTIN_BRANDS``); the stronger of the two matches is returned,
    tagged ``source: "watchlist"`` or ``"builtin"``.

    Returns ``None`` when nothing matches, or the input is too short to
    score meaningfully. Identical matches are skipped — the brand on its
    own domain is not a typosquat.

    Score mapping for the watchlist:
        distance 1, confusable-only  → 95  (visual phish — most dangerous)
        distance 1                   → 85
        distance 2, confusable-only  → 75
        distance 2                   → 55
    """
    if watchlist is not None:
        return _watchlist_check(domain, watchlist)
    own = _watchlist()
    hit = _watchlist_check(domain, own) if own else None
    label = _extract_label(domain)
    if label.lower() in own:
        return None  # the user's own brand on its own label
    builtin = _builtin_check(label) if _builtin_enabled() else None
    if hit is None or (builtin is not None and builtin["score"] > hit["score"]):
        return builtin
    return hit


def _watchlist_check(domain: str, watchlist: list[str]) -> dict | None:
    """The look-alike check against an explicit list of brands (the user's own)."""
    if not watchlist:
        return None

    label = _extract_label(domain)
    if len(label) < 4:
        return None

    # For each brand we track (raw_distance, canon_distance, brand, confusables).
    # Visual phish: raw differs but canon collapses to 0 — strongest signal.
    # Regular typo: raw == canon == 1 or 2 — also flagged but lower score.
    best: tuple[int, int, str, list[str]] | None = None
    for brand in watchlist:
        if label == brand:
            return None  # raw exact match — not a squat
        raw_d = _damerau_levenshtein(label.lower(), brand.lower())
        canon_d = _confusable_distance(label, brand)
        effective = min(raw_d, canon_d)
        if effective == 0 or effective > 2:
            # canon == 0 means a *confusable-only* lookalike — keep it.
            # canon > 2 (and raw > 2) means too far apart to flag.
            if canon_d == 0:
                effective = 0
            else:
                continue
        confusables = _detected_confusables(label, brand)
        candidate = (effective, raw_d, brand, confusables)
        if best is None or candidate < best:
            best = candidate

    if best is None:
        return None

    distance, raw_d, brand, confusables = best
    # "Confusable-only" = canon collapses entirely to the brand (distance 0
    # in canon-space) OR raw distance exceeds confusable distance (so the
    # edits are all visual substitutions).
    confusable_only = bool(confusables) and distance == 0

    if confusable_only:
        score = 95         # pure visual phish — most dangerous
    elif distance == 1:
        score = 85
    elif distance == 2 and bool(confusables):
        score = 75
    else:
        score = 55

    return {
        "score": score,
        "label": label,
        "match": brand,
        "distance": distance,
        "raw_distance": raw_d,
        "confusables": confusables,
        "source": "watchlist",
    }
