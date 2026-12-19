# ShadowScope — Architecture

> Single source of truth. Update with every change. Commit with the work.

## Overview

ShadowScope is a terminal-based IOC enrichment and risk-scoring tool. It accepts an Indicator of Compromise (IP, domain, URL, or file hash), fans out queries to multiple threat-intelligence sources **in parallel**, caches results in SQLite, and produces a composite risk score plus a rich terminal report.

## High-level data flow

```
            ┌──────────────┐
   user ───▶│ ioc_tool.ui  │  (CLI subcommands)
            │   cli.py     │
            └──────┬───────┘
                   │ value, ioc_type
                   ▼
            ┌──────────────┐
            │ core.parser  │  detect type (ip / domain / url / hash)
            └──────┬───────┘
                   ▼
            ┌──────────────┐         cache hit?
            │ core.enrich  │◀───────▶ core.database (SQLite, 24h TTL)
            └──────┬───────┘
                   │  asyncio.gather(*[asyncio.to_thread(source) ...])
                   │  ┌───────────┬───────────┬───────────┬──────────┐
                   ▼  ▼           ▼           ▼           ▼          ▼
              modules.vt  abuseipdb   shodan_mod   ipqs    ipinfo_mod  whois_mod
              greynoise   urlhaus     threatfox    otx     urlscan     malwarebazaar
              tor
                   │
                   ▼
            ┌──────────────┐
            │  core.score  │  composite risk 0-100
            └──────┬───────┘
                   │
                   │   (optional, --summary / ?summary=true)
                   │   ┌──────────────┐
                   ├──▶│  core.llm    │──▶ POST localhost:11434/api/generate (Ollama)
                   │   └──────┬───────┘    → 2-3 sentence verdict (None on failure)
                   ▼          ▼
            ┌──────────────┐
            │  ui.cli      │  render table + score banner [+ LLM verdict panel]
            └──────────────┘
```

## Concurrency model

Every enrichment source is an independent, blocking `requests` call (~500–2000 ms each). `core.enrich.enrich_ioc_async` dispatches each applicable source as an `asyncio.to_thread(...)` task, then awaits the full batch with `asyncio.gather(return_exceptions=True)`. Wall-clock time becomes roughly `max(per-source latency)` instead of the sum — measured ~9× speedup on a 10-source IP query in a synthetic 200 ms-per-source benchmark.

The modules stay sync (`requests`-based) on purpose. Switching to `aiohttp` would force rewriting every `ioc_tool/modules/*.py`, break the `responses`-mocking test suite, and add `aioresponses` as a dev dep — all for the same wall-clock outcome on this many calls. The thread-pool approach gives the same parallelism with zero module changes.

`enrich_ioc(value, ioc_type)` is preserved as a sync wrapper (it calls `asyncio.run(enrich_ioc_async(...))` internally) so every existing call site stays unchanged. The 24 h per-source cache pattern via `core.database.get_latest_enrichment` / `add_enrichment` is preserved — each thread checks its own cache row before issuing the network call, and `sqlite3.connect()` is opened per-call so each thread gets its own connection.

Per-source failures are **tri-state** (Nov 2026). A module still returns `None` for "no hit", but `core/http.py` keeps a per-task failure ledger (`failures_ctx`) recording every way a source can fail to *answer* — local bucket refusal, timeout, connection error, 429 after retry, 5xx, 401/403 — and `_run_source` turns a `None` with a ledger entry (or a fetcher exception) into an `Unavailable(display_name, reason)` marker instead of dropping it. The result then carries `degraded: true` and `unavailable: {"VirusTotal": "rate_limited", ...}`; the composite is still computed from the sources that answered, but when an **opinion** source is unavailable the score is not written to `last_score` / `score_history`, `watch` skips the delta, the CLI prints a yellow warning and the stream's `skipped` frame carries a `reason`. Info-only sources (Shodan, IPinfo, …) being unavailable flags `degraded` but still persists the score. Anything that still crashes at the task layer is dropped per the never-crash contract.

**Provider failover (VT → OTX).** `core/http.py` keeps a per-task `rate_limited_ctx` ContextVar; when an upstream returns a 429 we can't escape via retry (or our own token bucket refuses), the helper records the source key in that ledger. After the fan-out completes, `core/enrich._apply_vt_otx_failover` checks the ledger — if `virustotal` is flagged and the IOC type is one of the **URL-coverage-limited** set defined by `_OTX_FAILOVER_TYPES` (currently `{"ip", "domain", "hash"}` — URL is deliberately excluded because OTX's URL coverage is significantly thinner than VT's), the VT result entry is stamped with `fallback_used: 'otx'` (synthesising a placeholder if VT returned `None`), and OTX is invoked synchronously when it wasn't already in the planned task list. The annotation is transparency-only and does not feed into `calculate_final_risk`. Set `SHADOWSCOPE_FAILOVER_DISABLE=1` to disable.

**Spend order.** Some buckets are scarce (VirusTotal's free tier: 4 requests a minute), so in a batch the order decides which indicators get an answer and which come back `rate_limited`. `enrich.SPEND_PRIORITY` ranks indicator types: hash and URL first, then IP, e-mail, bare domain (CVE and ASN have no scarce source). It is applied twice. `enrich_many_async` *starts* a batch in that order (each priority group gets a 50 ms head start, since worker threads race to the bucket) and returns results in input order. And `core/ratelimit.py` serves the queue at an empty bucket by `ratelimit.priority_ctx` (set per run, carried into the worker thread by `asyncio.to_thread`), first-come within a priority. A URL's host and an e-mail's domain are looked up inside the parent's run and inherit its priority. The CLI bulk path, the MCP bulk tools and the REST `/enrich/bulk` and `/extract` endpoints all go through `enrich_many_async`.

**Wait mode** (`--wait`, `enrich_ioc(..., wait=seconds)`). By default a request gives up on an empty bucket after 30 s and the source is reported `rate_limited`. With `wait`, `http.patience_ctx` lets each request queue for that long instead (`--wait` uses 900 s), a batch runs 4 indicators at a time (each queued request holds a worker thread, so an unbounded fan-out would park the pool behind VirusTotal and stall the free sources too), and an upstream 429 without `Retry-After` is retried after one refill interval rather than one second. The run finishes complete; its duration is set by the scarcest source, about a minute per four VirusTotal lookups. `on_progress(done, total, result)` reports each finished indicator.

**Source tiers.** Sources are not equally cheap, so they are not all asked every time.

| Tier | What | When it runs |
|---|---|---|
| 0 | local: the 24 h cache, the user's own blocklist, downloaded lists (Tor, Feodo, KEV) | always; a fresh cached answer is used whatever its source |
| 1 | generous APIs: everything not named in `enrich.SCARCE_SOURCES` | always |
| 2 | scarce: VirusTotal (4 a minute, 500 a day), Censys (monthly quota) | only when the answer can still matter, or on a deep lookup |

`_build_enrich_tasks` wraps the scarce sources in a per-indicator `_SpendGate`; everything still runs in the one `gather` (and the one `as_completed` of the stream path). The gate keeps a running composite of what has answered and applies two rules:

- **VirusTotal** (gives a score) waits for the free sources that give a score, at most `_JUDGE_GRACE_S` (5 s). If they already put the indicator in **Critical** it is not asked: the composite is monotone, so its answer could not change the tier. Otherwise it is asked as before.
- **Censys** (describes, never scores) waits for every scoring source, VirusTotal included, and is asked only for an IP that scores **Medium or higher**: its 250 lookups a month go to hosts somebody will investigate.

A source left out is listed under `held: {source: reason}` on the result, stored in `iocs.last_held` so cached views agree, and sent as `held` on the stream's `skipped` event. It is not a failure: the result is not `degraded` and the score is written to history. `deep=True` (`--deep`, MCP `deep`, REST `?deep=true`, the dashboard's "ask them" button) and `SPEND_POLICY=full` ask everything. Watchlist re-checks always run deep, so a score is never compared against a run that asked fewer sources.

Cost: VirusTotal starts after the free sources instead of beside them, so a lookup that needs it takes about one VirusTotal round-trip longer. Within Critical the number can be lower than a full run would give (a VirusTotal hit can add the corroboration bonus); the tier is the same.

In a batch, `_SpendTurns` keeps the spend order intact: a bucket with free tokens serves whoever arrives first, and with the gate an indicator arrives only when its free sources are done. So a scarce request goes to the limiter only after every indicator of a higher rank has decided (asked, cached, held or finished).

**HTTP layer unification.** As of #61 + #65 every enrichment module — all 24 of them — issues outbound requests through `ioc_tool/core/http.py` rather than calling `requests.get` / `requests.post` directly. The helper centralises: per-source token-bucket rate limiting (see `core/ratelimit._DEFAULT_BUCKETS`), the 429 ledger that drives the VT→OTX failover above, request-time logging, and uniform timeout / retry semantics. Any new module **must** route through `core.http`; direct `requests` usage is now a review smell.

## Module map

| Path | Purpose |
|------|---------|
| `ioc_tool/main.py` | Entry point: loads `.env` (location from `core/paths.py`), forces UTF-8 stdio on Windows, hands off to `ui.cli.main()` |
| `ioc_tool/ui/cli.py` | Argparse subcommands (`enrich`, `triage`, `show`, `shodan`, `cases`, `history`, `diff`, `watch`, `cache`, `feeds`, `serve`, `supervise`); no arguments prints the list |
| `ioc_tool/core/parser.py` | Detect IOC type from string |
| `ioc_tool/core/triage.py` | Triage: finds and counts the indicators of a text, checks each against local data only (own lists, Feodo / SSLBL / Tor / KEV, offline feeds, cache) and ranks them with `block` / `watch` / `ignore` / `unknown`. No request, no download, no database write |
| `ioc_tool/core/feeds.py` | Offline feeds: downloads the URLhaus and ThreatFox dumps, keeps them in `data/feeds.db`, answers lookups from that copy. Never downloads on a lookup; never logs or stores the download address (it holds the Auth-Key) |
| `ioc_tool/core/related.py` | Related indicators for one cached IOC (same case / family / network / domain, hosts named in its data, shared tags). Reads SQLite only |
| `ioc_tool/core/search.py` | Search over the local cache (indicators, verdicts, notes, cases, tags, indexed fields; raw source text only with `deep`) with structured filters. A word matches an indicator by any part and text as a whole word (`ss_word`, a Python function registered on the connection, behind a `LIKE` pre-filter; `*` at an end lifts the limit). Reads SQLite only |
| `ioc_tool/core/urlinfo.py` | Local structure analysis, no network: `analyse_url` (host / port / path / extension / parameters + flags) and `analyse_email` (free / disposable provider, role mailbox, look-alike domain). Persisted as the `URL` and `Email` modules |
| `ioc_tool/core/screenshots.py` | urlscan.io screenshots on demand: lists scans from the cached answer, fetches `urlscan.io/screenshots/<uuid>.png` through `core.http` for ids that belong to the indicator, PNG/size checks, disk cache |
| `ioc_tool/core/usage.py` | Quota meter: per-source, per-UTC-day tally of requests sent through `core.http` (`api_usage`), optional quotas (`SHADOWSCOPE_QUOTAS`). Recording never raises and never creates a database |
| `ioc_tool/core/backup.py` | Consistent snapshot of the SQLite database (online backup API), validation of a candidate backup, and restore that first saves the live file as `*.pre-restore-<time>.bak` |
| `ioc_tool/core/userlists.py` | User-managed block / allow lists in SQLite (`user_lists`): exact indicators, CIDRs, domain suffixes. Allow → enrichment short-circuit; block → `Blocklist` source (100, weight 1.0), checked live on cached views |
| `ioc_tool/core/report.py` | Indicator and case reports: neutral blocks serialised to Markdown and to a printable HTML page. Defangs indicators, escapes source text. Reads SQLite only |
| `ioc_tool/core/importer.py` | Import from STIX 2.x / CSV / plain text: `parse` (read-only preview) and `apply` (register indicators with case, tags, notes, verdict). No provider calls |
| `ioc_tool/core/timeline.py` | Chronological events for one cached IOC: source-reported dates plus local history (score changes, verdicts, notes, cases, watchlist). Reads SQLite only |
| `ioc_tool/core/defang.py` | Defang/refang IOC strings |
| `ioc_tool/core/extractor.py` | Extract IOCs from arbitrary text blobs: IP, domain, URL (its host is listed as an indicator too), hash, e-mail, CVE id, AS number. `extract()` also returns `ignored`: values recognised and left out, each with a reason — `internal_address` / `internal_name`, `version_string` (`v1.2.3.4`), `same_file` (an MD5 or SHA-1 next to the SHA-256 of one file). `extract_iocs()` keeps the dict-only shape |
| `ioc_tool/core/internal.py` | The one definition of an indicator that never leaves the machine: private, loopback, link-local, CGNAT, multicast and reserved addresses; single-label hosts and names under `.local` / `.corp` / `.lan` / `.internal` / `.home.arpa`. Used by the extractor (leave out, report) and by `core/allowlist.py` (short-circuit enrichment with `reason: internal`, no configuration needed). No network |
| `ioc_tool/core/enrich.py` | Orchestrate per-source enrichment + cache lookups |
| `ioc_tool/core/database.py` | SQLite wrapper (IOCs + enrichments tables) |
| `ioc_tool/core/paths.py` | Resolves the `.env` file + `data/` dir: package dir in a checkout / Docker, per-user dir when installed from a wheel, `SHADOWSCOPE_HOME` overrides |
| `ioc_tool/core/score.py` | Per-source scoring, composite, tiers (`risk_tier`, `result_tier`, `count_opinions`) |
| `ioc_tool/core/classify.py` | Class labels (`tor_exit`, `scanner`, `cdn`, `public_resolver` ...) from fetched module data; never scores, no I/O |
| `ioc_tool/core/output.py` | JSON/CSV serializers for results |
| `ioc_tool/core/llm.py` | LLM-generated natural-language verdict via local Ollama (optional, `--summary` / `?summary=true`) |
| `ioc_tool/modules/vt.py` | VirusTotal v3 API client |
| `ioc_tool/modules/abuseipdb.py` | AbuseIPDB IP confidence lookup |
| `ioc_tool/modules/shodan_mod.py` | Shodan host info |
| `ioc_tool/modules/ip_quality_score.py` | IPQS fraud score |
| `ioc_tool/modules/ipinfo_mod.py` | IPinfo ASN/org/geo |
| `ioc_tool/modules/tor.py` | Match against Tor exit-node list |
| `ioc_tool/modules/whois_mod.py` | Domain registration data: RDAP first (`rdap.py`), WHOIS on port 43 as the fallback |
| `ioc_tool/modules/rdap.py` | RDAP domain lookup at the registry named by the IANA bootstrap file; maps the answer onto the WHOIS record's keys |
| `ioc_tool/modules/urlhaus.py` | abuse.ch URLhaus malicious URL / host lookup (no API key) |
| `ioc_tool/modules/threatfox.py` | abuse.ch ThreatFox IOC lookup (ip/domain/url/hash, no API key) |
| `ioc_tool/modules/malwarebazaar.py` | abuse.ch MalwareBazaar hash lookup (sample + family, no API key) |
| `ioc_tool/modules/yaraify.py` | abuse.ch YARAify hash lookup — YARA rules + ClamAV signatures that matched the file (summarised; lookup only) |
| `ioc_tool/modules/greynoise.py` | GreyNoise community classification — noise vs targeted |
| `ioc_tool/modules/otx.py` | AlienVault OTX pulse lookup — community / threat-actor reports |
| `ioc_tool/modules/urlscan.py` | URLscan.io historical scan search (IP / domain / URL — screenshots + verdicts) |
| `ioc_tool/modules/nvd.py` | NIST NVD CVE metadata (CVSS v3.1 base score + severity) |
| `ioc_tool/modules/epss.py` | FIRST.org EPSS exploit-prediction probability + percentile |
| `ioc_tool/modules/kev.py` | CISA KEV (Known Exploited Vulnerabilities) catalog membership |
| `ioc_tool/modules/ctlogs.py` | Certificate transparency via api.ctlogs.dev (primary; `CTLOGS_API_KEY` optional). Same output shape as crt.sh; `core.enrich._ct_fetch` falls back to `crtsh.py` on failure. Cache key `crtsh`, display `crt.sh`, `provider` field says which answered. |
| `ioc_tool/modules/pdns.py` | Passive DNS (Mnemonic free tier) — first-seen / last-seen / IP age (info-only, IP IOCs only) |
| `ioc_tool/data/ioc.db` | SQLite cache (gitignored) |
| `ioc_tool/data/tor_nodes.txt` | Tor exit-node IP list (gitignored cache) |
| `ioc_tool/data/cisa_kev.json` | CISA KEV catalog snapshot (gitignored cache, refreshed daily) |
| `ioc_tool/mcp_server.py` | MCP server (`shadowscope-mcp`, stdio) — in-process tools `enrich_ioc`, `enrich_many`, `extract_and_enrich`, `show_cached`, `list_sources`, `cache_stats` for agents such as Claude Code. Needs the `mcp` extra. `triage` ranks the indicators of a text from local data only (no provider calls). Analyst tools (local database only, no provider calls): `search_cache`, `related_indicators`, `ioc_timeline`, `report`, `record` (verdict, note and case in one call), `list_cases`, `watchlist`, `user_list`, `delete_ioc` |
| `ioc_tool/web/__init__.py` | REST API package marker |
| `scripts/install-windows.ps1` | Per-user Windows installer (venv + launcher + user PATH + `.env`), `-DryRun` / `-Uninstall [-Purge]`; `install-windows.cmd` wraps it for cmd.exe / double-click |
| `ioc_tool/web/api.py` | FastAPI app + routes — thin HTTP layer over `enrich_ioc_async` |
| `ioc_tool/web/static/index.html` | Dashboard shell: loads the vendored libraries, then the dashboard's own files with a `?v=N` stamp |
| `ioc_tool/web/static/brutal/` | Dashboard code (`*.jsx`, compiled in the browser by Babel) and CSS |
| `ioc_tool/web/static/shared/data.js` | Dashboard data layer: fetches the JSON API |
| `ioc_tool/web/static/vendor/` | Third-party files served locally: React, ReactDOM, Babel standalone, Leaflet, JetBrains Mono. `manifest.json` (source + SHA-384 per file), `licenses/`, `README.md` (how to update) |

The CLI subcommand `shadowscope serve` (handled in `ui/cli.py::handle_serve`) launches the FastAPI app under uvicorn — see the **REST API** section below.

## Source coverage matrix

| IOC type | VT | AbuseIPDB | Shodan | IPQS | IPinfo | Tor | WHOIS | URLhaus | ThreatFox | MalwareBazaar | GreyNoise | OTX | URLscan | NVD | EPSS | KEV |
|----------|----|-----------|--------|------|--------|-----|-------|---------|-----------|---------------|-----------|-----|---------|-----|------|-----|
| IP       | ✅ | ✅        | ✅     | ✅   | ✅     | ✅  | —     | ✅      | ✅        | —             | ✅        | ✅  | ✅      | —   | —    | —   |
| Domain   | ✅ | —         | —      | —    | —      | —   | ✅    | ✅      | ✅        | —             | —         | ✅  | ✅      | —   | —    | —   |
| URL      | ✅ | —         | —      | —    | —      | —   | —     | ✅      | ✅        | —             | —         | ✅  | ✅      | —   | —    | —   |
| Hash     | ✅ | —         | —      | —    | —      | —   | —     | —       | ✅        | ✅            | —         | ✅  | —       | —   | —    | —   |
| File     | —  | —         | —      | —    | —      | —   | —     | —       | —         | —             | —         | —   | —       | —   | —    | —   |
| CVE      | —  | —         | —      | —    | —      | —   | —     | —       | —         | —             | —         | —   | —       | ✅  | ✅   | ✅  |

## Risk-scoring algorithm

Per-source raw scores → weighted → **strongest signal + corroboration** → composite final score (0–100). (Score **v2**, Nov 2026; `score_version` is returned with every result and stored on `score_history` rows.)

| Source | Formula |
|--------|---------|
| VirusTotal | detection **count** (`malicious` + `0.5 × suspicious`): `>=20 → 95`, `>=6 → 85`, `>=3 → 65`, `>=1 → 35`, clean → `0` |
| AbuseIPDB  | `abuseConfidenceScore` (already 0–100) |
| IPQS       | `fraud_score` (already 0–100) |
| Tor        | `100` if on exit-node list else `0` |
| WHOIS age  | `<30d → 90`, `30–180d → 60`, `>180d → 10`, unknown → `50`. Offset-aware and naive dates both accepted (naive assumed UTC) |
| URLhaus    | weighed by how current the report is. **URL lookup:** online → `95`; offline and reported within 90 days (or undated) → `70`; offline and older → `50`; other hit → `80`. **Host lookup** (lists every URL ever reported on the host): any URL still online → `95`; host itself on Spamhaus DBL / SURBL (not `abused_legit_*`) → `80`; newest report within 90 days → `70`, within a year → `45`, older → `25`; hit with nothing dated → `50`. No data → `0` |
| ThreatFox  | hit & `confidence_level >= 75 → 95`, `>= 50 → 80`, other hit → `60`, no data → `0` |
| MalwareBazaar | `95` on any hit (sample known to abuse.ch), `0` if no data |
| YARAify    | Malpedia family rule → `90`; non-`PUA.` ClamAV signature → `85`; YARA rule named as malware → `80`; only `PUA.` signatures → `40`; only generic YARA rules → `20`; known but nothing matched → `0` |
| URL / Email | structure flags from `core/urlinfo.py`: strongest flag + 5 per extra flag, capped at `70` (weight `0.5`). An e-mail address not on a free mailbox provider also carries its domain's sources; context-only sources never feed that composite |
| GreyNoise  | `malicious=90`, `benign/riot=0`, `unknown=0`, none=`0` |
| OTX        | reputation first, pulses as a soft vote. OTX calls it benign (`false_positive`, or `validation` lists `whitelist` / `false_positive`) → `0`. Only OTX's own `reputation` is strong: `< -2` → `90`; `< 0` with ≥3 pulses → `75`, ≥1 pulse → `50`, none → `25`. Otherwise pulses stay at Low after weighting and never corroborate: ≥3 pulses with one naming an adversary or malware family → `50`; ≥10 → `35`; ≥3 or any attributed pulse → `25`; ≥1 → `10`. A host on a popularity list (`majestic`, `alexa`, `akamai`, `ad_network`) is capped at `10`. Pulses and their free-text `adversary` field are written by anyone, so they are not treated as attribution |
| Host       | URLs only: the composite of the URL's host (domain or IP), enriched and cached as its own indicator and carried in at weight `1.0`. The URL's final score is `max(own, host)`; the host's sources are not copied in. An allowlisted host contributes `0`; a degraded host lookup marks the URL degraded and the score is not written to history. `URL_HOST_FLOOR=0` turns it off |
| URLscan    | any result with malicious verdict → `90`; history exists, no malicious verdict → `30`; `total == 0` or no data → `0` |
| Shodan     | `0` (informational only — tags/ports/vulns shown but not scored) |
| IPinfo     | `0` (informational only — ASN/org/geo shown) |
| NVD        | `int(round(CVSS v3.1 baseScore * 10))` — 0 if no v3.1 metric |
| EPSS       | `max(round(epss * 100), percentile_bucket)` where the bucket is `>=0.99 → 90`, `>=0.95 → 75`, `>=0.90 → 60`, `>=0.70 → 35` |
| KEV        | `100` if listed in CISA KEV catalog, else `0` |

Composite (`core/score.py::calculate_final_risk`, score v2):

```
weighted_i = score_i × SOURCE_WEIGHTS[source_i]      (default 0.5; KEV/Feodo/SSLBL 1.0 … AbstractAPI 0.4)
final      = max(weighted_i) + 10 if ≥ 2 sources have weighted_i ≥ 50 else 0
             clamped to 0–100, half-up rounding
```

Why not a mean: v1 averaged every source that returned anything, so "looked, found nothing" was a 0 vote at full weight — a Tor exit with AbuseIPDB 100 + Pulsedive 95 came out 57 "Medium" and a Feodo-listed C2 next to seven quiet sources scored 14 "Safe". Threat intel is evidentiary: one confirmed blocklist hit is enough, and independent agreement should push higher, never lower. v2 is monotone (more evidence never lowers the score), zeros/missing sources are neutral, a lone tier-4 source cannot exceed Medium, and two independent strong sources reach Critical. Info-only sources (Shodan, IPinfo, Censys, rDNS, PDNS, ASN) are excluded before this step. `final_score` values written before v2 are not comparable with v2 values — compare `score_version` when diffing history.

**Local heuristics** (domain IOCs) are bundled into a single `Heuristics`
entry whose score is the **strongest** sub-signal (NRD / DGA / typosquat /
suspicious TLD / IDN homograph), not their mean — the checks are independent
detectors, so a sub-check with nothing to report must not cancel out a real
detection.

**Look-alike check** (`heuristics.typosquat_check`) compares the registrable label with two lists and keeps the stronger match (`typosquat.source`: `watchlist` or `builtin`):

| List | Compared | Flags |
|---|---|---|
| `WATCHLIST_DOMAINS` (the user's own names) | the whole label | visual substitution 95 · one edit 85 · two edits 75 / 55 |
| Built-in brands (about 70, `WATCHLIST_BUILTIN=0` turns it off) | the label and each hyphen-separated part | visual substitution of a 5+ letter brand 95 · one edit from an 8+ letter brand 60 · the brand itself beside a credential word (`login`, `verify`, `secure`, `billing` ...) 60 (`kind`: `confusable` / `typo` / `combo`) |

The built-in rules are stricter because nobody vetted those names against the user's traffic: plain typos of short brands are ordinary words (`goggle`, `stream`, `finance`), and brands that are generic words (`booking`, `visa`, `ups`) are left out. The brand on its own label is never a match, whatever the TLD. Like every heuristic it is weighted 0.5: a visual substitution alone reads 48 Medium, a combo 30 Low. A URL inherits it through the `Host` floor, an e-mail address through its domain.

Tiers:

| Range | Label    |
|-------|----------|
| 0–19  | Safe, or **Unknown** when no reputation source has a record |
| 20–39 | Low      |
| 40–59 | Medium   |
| 60–79 | High     |
| 80–100| Critical |

**Unknown is not Safe.** A source that has never seen an indicator answers "no hit" and is left out of `modules`, so a module's presence means "this source has a record", whatever its score. `score.count_opinions(modules)` counts those records, leaving out modules that only *describe* the indicator (`score.DESCRIPTIVE_MODULES`: `URL`, `Email`, `Heuristics`, `WHOIS`, `Allowlist` and the context-only sources); a URL's `Host` counts when the host itself has one. With zero opinions a score below 20 reads **Unknown**: an unregistered look-alike, a hash nobody has seen, or a run where every reputation source was unavailable. Evidence from the indicator's own structure still raises the tier, so 20 and above is unchanged. An allowlisted indicator was deliberately not looked up and reads Safe. Results carry `opinions` and `risk_tier`; the count is stored as `iocs.last_opinions` so cached views (search, reports, `show_cached`, the timeline's newest point) say the same. `risk_tier(score)` without a count keeps the plain mapping. One tier function for every surface: `score.risk_tier(score, opinions)` / `score.result_tier(result)`, mirrored by `window.RECORD_TIER` in the dashboard.

### Class labels: what it is, apart from how bad

`core/classify.py::classify(ioc_type, modules)` reads the fetched module data and returns `classes`: `[{key, label, evidence}]`. It never changes a score and does no I/O.

| Key | Said by |
|---|---|
| `tor_exit`, `vpn`, `proxy`, `relay` | consensus of provider flags (`web/_synthesis.py::synth_anon`), Shodan tags, a `tor-exit` reverse-DNS name |
| `public_resolver` | reverse DNS equal to a well-known resolver name (matched whole) |
| `scanner` | GreyNoise `noise`, reverse DNS under a research scanner's domain, Shodan tag |
| `common_service` | GreyNoise RIOT |
| `cdn`, `cloud` | the announcing organisation's name (IPinfo / Shodan / AbstractAPI / Censys), Shodan tags. First rule wins, so "Akamai Connected Cloud" is hosting, not the CDN |
| `popular_site`, `whitelisted` | OTX `validation` (domains, URLs, e-mail) |

Shown as chips in the dashboard, a `Class:` line in the CLI detail view and Markdown export, plain labels in compact MCP output (with evidence under `verbose`), and in the STIX description. The dashboard's old "CDN-fronted" chip searched every raw payload for a provider name and fired on a Tor exit whose pulses mentioned a CDN; it is replaced by these labels.

## Caching

- **Backend**: SQLite at `ioc_tool/data/ioc.db`
- **Tables**: `iocs`, `enrichments`, `ioc_tags`, `meta` (key/value, used by auto-prune scheduling)
- **Freshness TTL**: 24 h (`core.enrich.should_refresh`), tunable via `CACHE_TTL_HOURS` env. Controls *refetch*, not deletion.
- **Retention**: 90 d (default) — `enrichments` rows older than `RETENTION_DAYS` env are removed by the auto-prune janitor. Set `AUTO_PRUNE=0` to disable the in-process janitor (e.g. when you run `shadowscope cache prune` from cron instead).
- **Auto-prune**: at most once per process per workspace per day; silent on failure so it can never break the enrichment path.
- **Manual maintenance**: `shadowscope cache stats|prune|clear` — `stats` shows row counts + on-disk size + per-source breakdown; `prune` accepts `--older-than 30d|12h|...` plus `--keep-last N` to cap per-(ioc, source) history; `clear` wipes by `--source`, `--ioc`, or `--all` (exactly one filter required, `--yes` for non-interactive use); `delete <ioc>` removes one indicator with everything stored about it (source answers, index rows, notes, tags and case membership, score history, watch entry, verdict; `database.delete_ioc`, one transaction, block/allow entries kept). The same delete is `DELETE /api/ui/ioc?ioc=` (dashboard: Analyst section, asks twice) and the MCP tool `delete_ioc`, which only reports until `confirm=true`.
- **Effect**: repeat queries within freshness TTL hit cache → no API spend; long-term disk growth is bounded by retention.

### Registration data: RDAP, then WHOIS

The `WHOIS` source reads a domain's registration over RDAP (`modules/rdap.py`). The registry to ask comes from the IANA bootstrap file (`https://data.iana.org/rdap/dns.json`), kept as `data/rdap_dns.json` for a week (a stale copy is used when IANA does not answer), so a domain is sent to its own registry only. The registrable name is asked (`a.b.shop.example` -> `shop.example`). `to_record()` maps the answer onto the keys the WHOIS record always had (`creation_date`, `expiration_date`, `updated_date` as naive-UTC ISO text, `registrar`, `name_servers`, `status`, `dnssec`, and `org` / `country` when not redacted) plus `source: "rdap"` and `rdap_server`, so scoring, the new-domain heuristic, the timeline and the dashboard are unchanged. A 404 from the registry means the name does not exist (no hit). When the TLD has no RDAP service, or the service fails, `whois_mod` falls back to python-whois on port 43. `SHADOWSCOPE_RDAP=off` skips RDAP. Requests are counted under the `rdap` source key; the stored source key stays `whois`.

### Context line

`web/_synthesis.py` `context_bits(ioc_type, value, modules, geo)` returns the short facts that say what an indicator is (hosting and network for an IP, registrar and age for a domain, file name / type / size for a hash, CVSS / EPSS / KEV for a CVE, host of a URL, linked malware families from `families()`). The MCP server joins them into the `context` field of its compact results. The dashboard builds the same line in `enrichContextBits` (`brutal/enrich-view.jsx`); the two are kept alike by hand.

### Asking only some sources (`only`)

`enrich_ioc(..., only=[...])` (CLI `--only`, MCP `enrich_ioc(only=)`) sets `only_ctx` for the run. `_run_source` then answers for a source that was not named with its last stored row, whatever its age, and never calls its fetcher; a source with no stored row is simply absent. Sources in `LOCAL_SOURCES` (Tor, Feodo, SSLBL, KEV, URL, Email) are never switched off: the indicator is not sent anywhere (at most a public list is downloaded again). Source staging is off for such a run, so a named scarce source is asked. The composite and the stored score are computed over fresh and stored answers together, and the result carries `only`. `SOURCE_NAMES` lists every name; unknown names raise `ValueError` before any lookup.

### Offline feeds (`core/feeds.py`)

abuse.ch publishes the URLhaus and ThreatFox databases as files. A copy on this machine answers a lookup without sending the indicator anywhere and without a query.

| Feed | File | Holds | Looked up by |
|------|------|-------|--------------|
| URLhaus | `recent.csv` | URLs added in the past 30 days | URL (scheme and host lower-cased, trailing `/` dropped); host of those URLs (domain or IP) |
| ThreatFox | `full.csv.zip` | every current indicator (abuse.ch expires them after 6 months) | IP (`ip:port` rows filed under the IP), domain, URL, hash |

- **Store**: `data/feeds.db`, its own SQLite file (`feed_rows`, `feed_meta`), apart from the main database: large (about 150 MB for roughly 175 000 URLhaus and 190 000 ThreatFox rows, December 2026), rebuilt whole on each update, not worth a backup. One keyed table without a second index; each row's data is zlib-compressed JSON. Rows are stored in the shape of the query APIs' answers, so `calculate_urlhaus_score` / `calculate_threatfox_score` read them unchanged; a feed answer carries `via: "feed"` and `feed_date`.
- **Update**: `shadowscope feeds update [urlhaus|threatfox] [--force]`, and a daemon thread in the dashboard server and the MCP server (`start_background_refresh`: first check after 5 s, then hourly, downloads only a copy older than `SHADOWSCOPE_FEED_TTL_HOURS`, default 24). A lock file keeps it to one update per feed across processes. The new rows replace the old in one transaction; a download that fails, or a file with no usable row (changed format, error page), leaves the previous copy in place. Downloads and archive members above 400 MB are refused; an archive must hold exactly one file.
- **The download address is a secret.** The files are served at `https://<host>/v2/files/exports/<Auth-Key>/<file>`. The address is built in `feeds._fetch` only, sent without following redirects, and never written to a log, an exception message, a result or the store; a filter drops urllib3 debug records that hold the key while the download runs. A failure is reported as a reason (`HTTP 403`, `timeout`, `request failed (<ExceptionType>)`). A key with characters that do not belong in an address is refused before any request.
- **Use**: a lookup never downloads. `modules/urlhaus.py` and `modules/threatfox.py` ask their query API first; when it does not answer (no Auth-Key, rate limit, timeout, error status, body that is not JSON) they read the feed. An API that answered "no results" is believed: it knows more than the dump. `shadowscope feeds status`, `/api/ui/sources` (`feeds`) and the MCP `list_sources` tool (`_feeds`) show what is present and how old.
- **Switch**: `SHADOWSCOPE_FEEDS=auto` (default) / `manual` (only the command updates) / `off` (no update, lookups ignore the copy).
- **The small lists** (Feodo, SSLBL, Tor exits, CISA KEV) keep their own files and their own 24 h refresh on a live lookup. `feeds.update_lists()` refreshes the ones that are missing or old, so `shadowscope feeds update` (no feed named) prepares everything a local check reads; `feeds status` lists them. The background thread refreshes the two feeds only. SSLBL is published as CSV only (`sslblacklist.csv`: listing date, SHA-1, reason); `modules/sslbl.py` parses it and stores a JSON list, and a download that parses to nothing leaves the old file in place.

### Triage (`core/triage.py`)

`shadowscope triage <file|->` and the MCP tool `triage(text)` answer "which of these matter" for a log, an alert or a report, from local data only.

1. **Find and count** (`find`): the extractor decides what an indicator is (defanged forms included); CVE ids are added; each is counted as often as it occurs. A host that is only ever written as part of a URL gets no row of its own (the URL's row carries the host's evidence). More than 5 000 distinct indicators: the rest is counted, not checked.
2. **Skip internal** (`internal_reason`): whatever the extractor already set aside as internal (`core/internal.py`, the rule the whole app uses), plus triage's own wider list: private, loopback, link-local, carrier-NAT, multicast and reserved addresses; `localhost` and names under `.local`, `.lan`, `.internal`, `.intranet`, `.corp`, `.home`, `.localdomain`, `.home.arpa`; URLs on such hosts.
3. **Check locally** (`check_local`), reading only: your allowlist (stops there: `ignore`), your blocklist (100), Feodo, SSLBL, Tor exits and CISA KEV as they are on disk (never refreshed here), the URLhaus and ThreatFox feeds, then the cache (last stored score, opinion count, your verdict). Local hits go through the same scorers and weights as a live lookup (`calculate_final_risk`); the result is the higher of that and the stored score. A URL is never better than its host.
4. **Decide**: your verdict first (`malicious` → block, `benign` / `false_positive` → ignore, `suspicious` → at least watch); else score ≥ 60 `block`, ≥ 20 `watch`; below that `ignore` only when a source vouched for it (tier Safe), otherwise `unknown`. Unknown is not a clean bill: nothing local has seen it.
5. **Rank** (`rank`): score, then how often it was seen; allowlisted last.

The result names local data that was missing or old (`local_data.gaps`, and in the one-line `summary`), so an empty answer from a machine with no feeds is not read as "clean". `--live` (CLI only) is the second step: the shown, not-allowlisted indicators go through `enrich_many`, their entries are replaced by the live result (`apply_live`) and the list is ranked again. The MCP tool never looks anything up; a client passes what it wants judged to `enrich_many`.

## LLM verdict

Optional natural-language layer on top of the structured enrichment. After `core.score` produces the composite risk, callers can opt in (`--summary` on the CLI, `?summary=true` on the API) to have `core.llm.summarize()` call a local Ollama HTTP server and return a 2-3 sentence analyst-grade verdict that names the dominant signals and recommends a next action.

* **Endpoint** — `POST {OLLAMA_BASE_URL}/api/generate` (default `http://localhost:11434`)
* **Model**    — `OLLAMA_MODEL` (default `llama3.2`)
* **Timeout**  — 30 s by default; tweakable via the `timeout` argument
* **Prompt**   — built by `_build_prompt(result)` from the enrichment dict: IOC value, type, composite score + tier, then one line per source with score and 1–3 key facts (VirusTotal `5/93 malicious`, AbuseIPDB `confidence 95`, URLhaus `threat=malware_download`, etc.). Total stays under ~600 chars so small local models handle it without truncation.
* **Fallback** — connection error, timeout, non-200, malformed JSON, or missing `response` field all return `None`. The CLI surfaces a dim "LLM summary unavailable" note; the REST API simply omits the `llm_summary` key. **ShadowScope never crashes because Ollama is offline.**
* **Available?** — `llm.state()` asks the server for its model list (`GET {OLLAMA_BASE_URL}/api/tags`, 1 s timeout, answer kept for a minute) and returns `{available, server, model}`: `server` when one answers, `available` only when the configured model is installed on it. No indicator and no prompt is sent. `/api/ui/sources` carries it as `llm`, and the dashboard shows its **LLM verdict** checkbox only when `available` is true.
* **Bulk**     — `/enrich/bulk` and `/extract` parallelise summarisation across results via `asyncio.gather(asyncio.to_thread(llm.summarize, r), ...)` since each call is independent network I/O.

The feature is purely additive — disable it by omitting the flag/query param, and ShadowScope behaves exactly as before.

## Configuration

All secrets in `.env` (gitignored). Template: `ioc_tool/.env.example` (also shipped in the wheel). See [`API_KEYS.md`](API_KEYS.md) for provider details.

### Config + data location (`core/paths.py`)

| Layout | `.env` | `data/` (SQLite, feed mirrors) |
|--------|--------|--------------------------------|
| Source checkout / Docker | `ioc_tool/.env` | `ioc_tool/data/` |
| Installed wheel (pip / pipx / Windows installer) — Windows | `%LOCALAPPDATA%\ShadowScope\.env` | `%LOCALAPPDATA%\ShadowScope\data\` |
| Installed wheel — macOS | `~/Library/Application Support/ShadowScope/.env` | `…/ShadowScope/data/` |
| Installed wheel — Linux | `${XDG_DATA_HOME:-~/.local/share}/shadowscope/.env` | `…/shadowscope/data/` |
| `SHADOWSCOPE_HOME=<dir>` set in the process env | `<dir>/.env` | `<dir>/data/` |

"Installed" means the package directory sits under `site-packages` / `dist-packages`. `SHADOWSCOPE_HOME` must come from the real environment — it decides where `.env` is, so it can't live inside it. The `.env` file is read as `utf-8-sig` so a Notepad BOM doesn't swallow the first key.

### Behavioural env vars (no key required)

| Variable | Purpose |
|----------|---------|
| `SHADOWSCOPE_WEBHOOK_URL` | Default outbound webhook for `shadowscope enrich --webhook ...`. Resolved at handler time so wrapping scripts can set it after import; `--webhook` on the command line wins when both are present. |
| `SHADOWSCOPE_WEBHOOK_ALLOW_PRIVATE` | (Coordinated with CORE agent's SSRF hardening — may not be merged yet.) When `1`, the webhook helper will permit outbound POSTs to private/loopback IP ranges. Default unset = block to mitigate SSRF abuse via user-supplied URLs. Refer to the matching CORE PR for the authoritative semantics. |
| `RATELIMIT_WEBHOOK` | Override the outbound `webhook` token-bucket. Format `CAPACITY/PERIOD_SECONDS`, e.g. `RATELIMIT_WEBHOOK=20/1` for 20/s. Default `10/1`. |
| `RATELIMIT_WEBHOOK_DISABLE` | `1` disables the `webhook` bucket entirely — useful for tests / one-shot deliveries that already gate concurrency upstream. |
| `RATELIMIT_<SOURCE>` / `RATELIMIT_<SOURCE>_DISABLE` | Per-source overrides for any bucket in `_DEFAULT_BUCKETS` (vt, otx, pdns, …). Format mirrors `RATELIMIT_WEBHOOK`. |
| `SHADOWSCOPE_FAILOVER_DISABLE` | `1` disables the VT→OTX failover described above. |
| `CACHE_TTL_HOURS` | Refetch threshold (default 24 h, float ok). |
| `SHADOWSCOPE_FEEDS` | Offline feeds: `auto` (default; the server and the MCP server keep them fresh), `manual` (only `shadowscope feeds update`), `off` (ignored). |
| `SHADOWSCOPE_FEED_TTL_HOURS` | Age after which a feed copy is downloaded again (default 24). |
| `URLHAUS_FEED_FILE`, `THREATFOX_FEED_FILE` | Another export file name than `recent.csv` / `full.csv.zip` (plain file names only; `.zip` is unpacked). |
| `URL_HOST_FLOOR` | `0` stops a URL lookup from also enriching the URL's host (default on: a URL never scores below its host). |
| `RETENTION_DAYS` | Per-(ioc, source) row age cap before the in-process janitor prunes (default 90 d). |
| `AUTO_PRUNE` | `0` disables the in-process janitor entirely. |
| `WATCHLIST_DOMAINS`, `ALLOWLIST_CIDRS`, `ALLOWLIST_DOMAINS` | Heuristics / pre-enrichment filters; see comments in `.env.example`. |
| `SPEND_POLICY` | `staged` (default): scarce sources (VirusTotal, Censys) are asked only when their answer can still matter; see Source tiers. `full` asks every source every time. |
| `WATCHLIST_BUILTIN` | Default on. `0` turns off the built-in brand list of the look-alike check (`heuristics._BUILTIN_BRANDS`). |

## Conventions

- **Language**: Python 3.10+ (developed on 3.13)
- **Style**: PEP 8, 4-space indent, type hints on new code
- **Errors**: API failures return `None`; never crash the CLI
- **Cache-aware**: every module wraps API call in `should_refresh()` check
- **Secrets**: never log, print, or commit `.env`

## Adding a new enrichment source

1. Create `ioc_tool/modules/<source>.py` exposing `enrich_ip()` / `enrich_domain()` / etc.
2. Add scoring helper to `ioc_tool/core/score.py` if it produces a score.
3. Wire into `ioc_tool/core/enrich.py` next to existing source blocks (preserve cache pattern).
4. Add env-var name to `ioc_tool/.env.example` and to `docs/API_KEYS.md`.
5. Add a smoke test in `tests/`.

## REST API

`shadowscope serve` exposes the enrichment pipeline as a JSON REST API for external consumers (notably the homelab secops dashboard). The HTTP layer (`ioc_tool/web/api.py`) is intentionally thin — it parses params, refangs input, delegates to `enrich_ioc_async`, and serialises the result. No new enrichment logic lives in the API.

### Bind defaults

| Setting | Default | CLI flag |
|---------|---------|----------|
| Host    | `127.0.0.1` | `--host` |
| Port    | `8765`      | `--port` |
| Reload  | off         | `--reload` (dev only — uvicorn requires import-string target) |

### Endpoints

| Method | Path | Purpose |
|--------|------|---------|
| GET    | `/` | Service info — version + endpoint list |
| GET    | `/health` | Liveness probe — always public, returns `{"status": "ok"}` |
| GET    | `/enrich?ioc=<value>[&defang=true][&deep=true]` | Enrich a single IOC (auto-detected, refanged). `deep` asks the scarce sources too |
| POST   | `/enrich/bulk` | Body `{"iocs": [...]}` — enrich every IOC concurrently via `asyncio.gather` |
| POST   | `/extract` | Body `{"text": "..."}` — pull IOCs from a text blob, then enrich each |
| GET    | `/show?ioc=<value>[&defang=true]` | Return cached enrichment without refetching — 404 if not in cache |
| GET    | `/sources` | Map of `source_name → bool` indicating whether the API key is set. **Never returns key values.** |
| GET    | `/api/ui/enrich/stream?ioc=<v>[&defang&no_cache&deep]` | SSE stream of per-source progress for one IOC. Events: `meta` (`{ioc, type, pending}`) once at start; `module` (`{name, entry}`) as each source resolves via `asyncio.as_completed`; `skipped` (`{name}`) when a source returns `None` (no data / API key missing), with `reason` when it did not answer and `held` when it was not asked to save quota; `final` (the same UI-shaped payload `/api/ui/enrich` returns). `module` + `skipped` counts sum to `pending` so the dashboard's landed/total counter doesn't stall on soft-fail sources. Same auth + `?defang` semantics as the blocking endpoint. |
| GET    | `/api/ui/recent?limit=N` | Newest cached IOCs (default 8, max 50) reshaped for the dashboard's recent strip. Reads `iocs` desc by `last_seen`, rebuilds modules from cache — no API spend. Empty list when the workspace has never been enriched. |
| GET    | `/api/ui/pivot?kind=<kind>&value=<v>[&limit=N&exclude=<ioc>]` | Cache-wide related-IOC lookup. `kind`: `tag` / `malware` / `family` / `registrar` / `ioc` / `any`. Substring scan over persisted JSON; quoted-literal match for known string-field kinds avoids false positives (`"emotet"` won't match `emotetable`). Powers the dashboard's PivotPanel "RELATED" groups. |
| GET    | `/api/ui/related?ioc=<v>[&limit=N]` | Related indicators for one cached IOC, grouped by what they share (case, malware family, network, registered domain, hosts named in its DNS / rDNS / PDNS data, certificate subdomains, tags, registrar). Cache-only (`core/related.py`); items carry `cached` true/false. Powers the dashboard's RELATED panel. |
| GET    | `/api/ui/timeline?ioc=<v>` | Every dated fact about one cached IOC, newest first (`core/timeline.py`). Events carry `kind` (source / score / analyst / local), `date_only`, `future`. Cache-only. |
| GET    | `/api/ui/screenshots?ioc=<v>` | Past urlscan.io scans with a screenshot, from the cached answer. Cache-only. |
| GET    | `/api/ui/screenshot?ioc=<v>&uuid=<id>` | `image/png` for one of those scans, fetched server-side and cached on disk. 404 unless the id is listed for that indicator; 502 if urlscan.io returns no PNG. |
| GET    | `/api/ui/usage` | Requests this install sent per source: today / 7 days / month, 429s, failures, locally held, and `quota` where known (`core/usage.py`). |
| GET    | `/api/ui/backup` | Download a consistent copy of the local database (`core/backup.py`). No secrets: API keys live in `.env`. |
| POST   | `/api/ui/restore[?dry_run=true]` | Raw body = a backup file (≤ 1 GB). `dry_run` only validates and reports counts; the real run needs `X-Confirm: restore` and saves the current database as `*.pre-restore-<time>.bak` first. 422 for anything that is not a healthy ShadowScope database. |
| GET    | `/api/ui/cached?ioc=` | One stored indicator in the dashboard's record shape (the same as a row of `/api/ui/recent`), read from the local database only. 404 when it was never looked up or has no enrichment left; it never starts a lookup. Backs the deep link. |
| GET    | `/api/ui/tabs` | `{watch, cases, lists}`: how many entries the optional tabs hold. Local reads only. The dashboard hides a tab while its count is 0. |
| GET / POST / DELETE | `/api/ui/lists[/{id}]` | The user's block / allow lists (`core/userlists.py`). POST body `{list: block\|allow, pattern, note?}`; 422 on an unusable or too-wide pattern. UI records carry `listed`. |
| GET    | `/api/ui/report?ioc=<v>&format=md\|html` | Shareable report on one cached IOC (`core/report.py`): `{format, filename, content}`. `html` is a self-contained page for Print → Save as PDF. Cache-only. |
| GET    | `/api/ui/cases/{case}/report?format=md\|html` | Same for a case: summary table plus a section per member. |
| POST   | `/api/ui/import/preview` | Body `{text}` (≤ 2 MB). Detects STIX / CSV / text and returns the indicators with any case, tags, note, verdict and a `cached` flag (`core/importer.py`). Writes nothing. |
| POST   | `/api/ui/import/apply` | Body `{rows, case?}` (≤ 2000 rows, re-validated). Registers them un-enriched with their details; idempotent; never overwrites a verdict. No provider calls. |
| GET    | `/api/ui/search?q=&type=&min_score=&max_score=&verdict=&case=&watched=&has_notes=&since_days=&min_change=&deep=&sort=&limit=&offset=` | Search everything stored locally (`core/search.py`). Words are ANDed and match text as whole words (an indicator by any part; `word*` for a prefix); `deep=true` also scans the raw text of stored source answers (off by default); each row lists where it matched and carries `change`, the last recorded step of its score (snapshots of one score formula only; `null` with fewer than two). `min_change=N` keeps indicators that moved by N or more, up or down. Cache-only. Powers the Indicators tab. |
| GET / POST / DELETE | `/api/ui/filters[/{name}]` | Saved searches for the Indicators tab (`saved_filters` table). |
| GET    | `/api/ui/cases` | List every case in the workspace with member IOC values, count, derived severity (max member `last_score`), and earliest tag creation as `opened`. Backs the Cases tab. |
| PATCH  | `/api/ui/iocs/{value}/case` | Body `{"case": "<name>" \| null}` — assign or detach. Refangs the path value. 404 when the IOC isn't in the cache (enrich first). An IOC can belong to at most one case at a time; reassigning replaces the prior tag row. |
| DELETE | `/api/ui/cases/{case}` | Detach every IOC from a case. The underlying IOCs + their enrichments are preserved; only the case relationship is removed. Idempotent: unknown case returns `removed: 0`. |
| GET    | `/api/ui/score_history?ioc=<v>[&limit=N]` | Per-IOC score timeline from the `score_history` table (#58). Powers the dashboard sparkline. Each row is `{captured_at, score}`; newest first; `limit` defaults to 50, max 500. |
| GET    | `/api/ui/events` | Server-Sent Events stream of dashboard-relevant deltas (#59 + #62). Event types: `enrichment` (new IOC finished), `score_delta` (cached IOC re-enriched with a different score), `case` (case mutation). In-process broadcaster only — late subscribers see events from connect time onward, not history. |
| GET    | `/ui` | Dashboard SPA shell (HTML). No auth — the data behind it is what's gated. |
| GET    | `/static/*` | Dashboard CSS / JS assets. No auth. |

Every enrichment endpoint accepts an optional `?defang=true` query param that defangs the returned `ioc` field (uses `core.defang.defang()`).

### Auth model

Bearer token via the `SHADOWSCOPE_API_TOKEN` env var.

* **Unset** — auth disabled. Suitable for localhost-only homelab use.
* **Set** — every endpoint except `/health` requires `Authorization: Bearer <token>`. Missing/malformed header → `401`. Wrong token → `403`. Error messages are deliberately generic and never reveal whether the token is configured.

`/api/ui/events` (the SSE stream consumed by the dashboard) accepts the token via the `?token=<v>` query param instead of `Authorization:` — `EventSource` can't set request headers. Same env var, same comparison. The dashboard's `shadowscopeSubscribeEvents` helper appends it from `sessionStorage.ss_api_token` automatically.

`SHADOWSCOPE_SSE_HEARTBEAT_S` (default `25.0`) controls how often `/api/ui/events` emits a `: heartbeat` comment line when the bus is idle. Lower it in tests; raise it if a proxy in front of ShadowScope tolerates longer idles.

### CORS

Configured via `SHADOWSCOPE_CORS_ORIGINS` (comma-separated origins). Defaults: `*` (open) when `SHADOWSCOPE_API_TOKEN` is unset; `http://localhost:8765,http://127.0.0.1:8765` (loopback only) when the token is set so a stolen token can't be replayed cross-origin. Override explicitly to lock to a non-loopback dashboard origin in production-style deployments, e.g. `SHADOWSCOPE_CORS_ORIGINS=https://secops.lan`.

### Integration with homelab consumers

The homelab "secops web service" treats ShadowScope as a callable HTTP API. Recommended deployment:

* Bind `127.0.0.1:8765` (or a Docker-internal network) — never expose directly to the public internet.
* Generate a token: `export SHADOWSCOPE_API_TOKEN=$(openssl rand -hex 32)` and pass it as a Bearer header from the dashboard.
* Set `SHADOWSCOPE_CORS_ORIGINS` to the dashboard's exact origin when leaving permissive defaults.

### Dashboard

The dashboard (`GET /ui`) is a single-page UI served from `ioc_tool/web/static/` — React with JSX compiled in the browser, no build step. CSS/JS load from stable `/static/<file>` paths via FastAPI's `StaticFiles` mount. The dashboard route itself is **not** auth-gated; the HTML shell is harmless and the per-fetch JSON calls inside the JS carry the bearer token.

**No third-party loads** — React, ReactDOM, Babel standalone, Leaflet and the JetBrains Mono font are vendored under `web/static/vendor/` and served from `/static/vendor/`, so the dashboard works offline and opening it contacts no other host. The files are the published bytes: `vendor/manifest.json` records each file's source and SHA-384, and `tests/test_dashboard_assets.py` checks the files against it, checks that `index.html` and the stylesheets name no remote URL, and pins the set of hosts the dashboard code mentions at all. The one remote load left is opt-in: the Network Geo map draws a plain latitude/longitude grid by default, and its "street map" switch (remembered in `localStorage` as `ss_map_tiles`) loads tiles from `tile.openstreetmap.org`, which then sees the map area being viewed (not the indicator). Links to `cwe.mitre.org` / `attack.mitre.org` are plain links the analyst may click.

**Static caching** — `/static/*` is served with `Cache-Control: no-cache` (`api._RevalidatedStatic`): the browser keeps its copy but asks before reusing it, and an unchanged file costs one `304`. Without the header browsers guessed a lifetime from the file's age and ran old scripts against a new API after an update. The `?v=N` stamp in `index.html` is still bumped on a static change, as a second guard for browsers holding files from before this header existed.

**Standalone use** — open `http://<host>:8765/ui` in a browser. If `SHADOWSCOPE_API_TOKEN` is set, the page surfaces an inline auth banner where the user can paste the token; it's kept in memory for the page lifetime only (never `localStorage` — that's an XSS risk).

**Iframe embed pattern** (homelab secops web service):

```html
<iframe
  src="http://shadowscope.lan:8765/ui?token=<bearer-token>"
  referrerpolicy="no-referrer"
  sandbox="allow-scripts allow-same-origin"
  style="width:100%;height:100vh;border:0"></iframe>
```

The dashboard reads `?token=<v>` from `window.location.search` on load and injects it into every fetch as `Authorization: Bearer <v>`. The HTML sets `<meta name="referrer" content="no-referrer">` and ShadowScope does not emit `X-Frame-Options` / `Content-Security-Policy: frame-ancestors`, so embedding works out of the box. Lock down CORS (`SHADOWSCOPE_CORS_ORIGINS`) to the embedding dashboard's origin in production.

**Tabs** — Enrich, Indicators, Watch, Cases, Lists, Diff, Cache. *Indicators* (`screens.jsx::IndicatorsView`) is the one table of everything stored locally; it replaced three tabs that each listed indicators their own way. It is the old Search tab (`/api/ui/search`, filters, saved filters, CSV export) plus the old Batch tab's paste / drop / STIX-CSV import panel (`AddIndicatorsPanel`, behind "+ ADD INDICATORS") plus what the Watch tab's history feed showed: a `change` column and a `|Δ| ≥ 20` filter, refreshed from the `/api/ui/events` stream whenever a score is recorded. *Watch* is the watchlist only.

**Indicator page (Enrich tab)** — the first screen answers "what is it, how bad, why": a verdict line (score, tier, type, indicator, how many sources flag it and the strongest one, your own verdict if set), the notices that qualify it (class labels, degraded, not asked, score change, case), one context line (`enrichContextBits`: place / network / reverse DNS / open ports for an IP; registrar and age for a domain; file name, type and size for a hash; CVSS, EPSS and KEV for a CVE; plus a linked malware family), then the evidence table (one row per source, click to leave a source out of the score). Everything else is a collapsed section (`Fold`): analyst tools, score breakdown (radar), named threats, network and map, type detail, history, page screenshot, related indicators, AI summary. A section's body is mounted only while it is open, so a closed one costs no request (related indicators, timeline, score history and screenshots each fetch on mount). Open or closed is remembered per section in `localStorage` (`ss_fold_<id>`), not per indicator. `tests/test_dashboard_layout.py` pins the tab list and the order of the first screen.

**Deep link** — `/ui#ioc=<value>` opens that indicator on the Enrich tab (`deepLinkIoc` and `openDeepLink` in `app.jsx`, read after the recent strip is seeded and again on `hashchange`). Everything after `#ioc=` is the value, percent-decoded, so a URL indicator needs no escaping beyond `#`; defanged values are fine. The page reads it with `GET /api/ui/cached`, which only reads the local database. An indicator that is not cached is put in the input bar with a notice and waits for the ENRICH button: a link can be opened by any program or web page, so it must not be able to send an indicator to a provider or spend quota. The value sits in the fragment, which the browser does not send to the server, so it stays out of the access log.

**Optional tabs** — Watch, Cases and Lists matter only once something is in them. `GET /api/ui/tabs` returns `{watch, cases, lists}` counts (local reads); a tab whose count is 0 is left out of the strip and listed under "+ MORE" instead. The open tab is always shown and the shortcuts (`g w`, `g c`, `g l`) keep working. The counts are re-read on load, on every tab switch and after any write the page makes (`ssApi` fires `ss-tabs-changed`); if the read fails they count as unknown and every tab shows.

**Recent strip** — the row of score pills at the top of the Enrich tab seeds from `/api/ui/recent` on mount (newest 8 cached IOCs), then prepends each new enrichment in front. A fresh workspace shows an empty-state prompt instead of demo data, so the strip always reflects real cache state. The "clear strip" button next to the count is **view-only**: it resets the React `results` array but leaves SQLite untouched. To delete cached enrichments use the Cache tab → `/api/cache/clear` (gated, requires a filter — by source / IOC / `all=true`).

## Container deployment

ShadowScope is packaged for drop-in use inside a docker-compose homelab stack.

* **Dockerfile** — multi-stage build on `python:3.12-slim`. Stage 1 installs `requirements.txt` into `/opt/venv`; stage 2 copies the venv + `ioc_tool/` package, drops to a non-root `shadowscope` user, exposes `8765`, and HEALTHCHECKs the FastAPI `/health` route with a stdlib `urllib.request` probe. Default CMD is `python -m ioc_tool.main serve --host 0.0.0.0 --port 8765`.
* **docker-compose.yml** — single `shadowscope` service. Mounts a named `shadowscope-data` volume at `/app/ioc_tool/data` so the SQLite cache (`ioc.db`) and CISA KEV snapshot (`cisa_kev.json`) survive container restarts. Pulls all secrets + tuneables from a sibling `.env` file (`VT_API_KEY`, `ABUSEIPDB_API_KEY`, …, `SHADOWSCOPE_API_TOKEN`, `SHADOWSCOPE_CORS_ORIGINS`, `OLLAMA_BASE_URL`, `OLLAMA_MODEL`). Adds `extra_hosts: ["host.docker.internal:host-gateway"]` so the container can reach the host's Ollama on Linux Docker.

**Run it**

```bash
cp .env.example .env
# fill in keys
docker compose up -d
curl http://localhost:8765/health
```

Consumers (e.g. the homelab secops web service) point at `http://shadowscope:8765/...` when sharing a compose network, or `http://localhost:8765/...` when binding to the host.

## Open work

See [`ROADMAP.md`](ROADMAP.md) for the active backlog.
