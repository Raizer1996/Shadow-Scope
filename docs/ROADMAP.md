# ShadowScope — Roadmap

Public backlog. Items marked **[issue]** will be promoted to GitHub Issues with milestone labels once the repo is pushed.

Organized by **release milestone** (foundational → expansion → polish) and by **category** within each.

---

## v0.2 — Quality + Speed (foundations) ✅

### Engineering
- [x] **Type hints + mypy clean** on public functions — mypy passes on 36 source files (non-strict baseline, ignore_missing_imports)
- [x] **GitHub Actions CI matrix** — ruff lint + mypy + pytest on py3.10/3.11/3.12; `pyproject.toml` with ruff (E/W/F/I/B/UP/SIM) + mypy config; CI/mypy/ruff badges in README

---

## v0.3 — Output + Bulk (analyst usability)

### Output formats
- [x] **STIX 2.1 export** (`--stix`) — hand-rolled bundle with indicator SDOs (stable uuid5 IDs, score-mapped indicator_types, ShadowScope labels)
- [x] **Markdown report** (`--md`) — case-doc with score banner, per-source table, heuristics block, optional LLM verdict
- [ ] ~~**PDF report** (`--pdf`)~~ — dropped as not relevant for current users (use `--md` and render to PDF externally if needed).

### Bulk + I/O
- [x] **Bulk mode** (`-f iocs.txt`) — parallel fan-out across IOCs via `enrich_many` / `enrich_many_async` (asyncio.gather over per-IOC tasks)
- [x] **Pipe support** (`echo 1.2.3.4 | shadowscope enrich -`) — stdin sentinel routes through the text-extractor pipeline
- [x] **Punycode decode** — `idn_check` in heuristics module: decodes `xn--` labels, flags mixed-script homograph (Cyrillic 'а' in Latin context = 90, pure-script IDN = 50)

### Cache / freshness
- [x] **Configurable cache TTL** — env `CACHE_TTL_HOURS` (float supported, fallback 24 h)
- [x] **Tor list auto-refresh** — staleness check via file mtime + `TOR_LIST_TTL_HOURS` env (default 24 h); refresh on first miss or expiry
- [x] **Force refresh flag** — `--no-cache` CLI flag + `enrich_ioc(no_cache=)` kwarg, propagated via `ContextVar`
- [x] **Cache retention & cleanup** — `enrichments` rows no longer grow forever. New `RETENTION_DAYS` env (default 90 d) drives an opportunistic auto-prune janitor (one age-prune per process per workspace per 24 h; opt-out via `AUTO_PRUNE=0`). New `shadowscope cache {stats,prune,clear}` CLI for manual inspection and explicit wipes — `prune --older-than 30d|12h|...` with optional `--keep-last N` per (ioc, source); `clear --source X | --ioc Y | --all` (exactly one filter, `--yes` skips the confirm). New `meta` key/value table holds the last-prune timestamp (2026-05-16)

---

## v0.4 — New Sources (intel breadth)

### Free / freemium IOC sources
- [x] **abuse.ch Feodo Tracker** — botnet C2 IP blocklist, mirrored to disk with `FEODO_LIST_TTL_HOURS` env (default 24 h); scored 95 online / 70 offline
- [x] **abuse.ch SSL Blacklist** — SHA-1 cert fingerprints, mirrored to disk; short-circuits non-SHA1 inputs; hit → 95
- [x] **crt.sh certificate transparency** — subdomain enumeration + recent-issuance metadata; info-only score (15 ≥100 certs, 30 ≥1000)
- [ ] **SecurityTrails** — passive DNS, historical WHOIS, subdomain enum. **[issue]**
- [x] **Pulsedive** — free aggregator, anonymous tier works; optional `PULSEDIVE_API_KEY` unlocks higher quota; risk-tier mapped to 0-100 (critical=95, high=80, medium=55, low=25)
- [ ] **IBM X-Force Exchange** — free tier reputation. **[issue]**
- [ ] **Cisco Talos** — IP/domain reputation. **[issue]**
- [ ] **Censys** — alternative to Shodan, free academic tier. **[issue]**
- [ ] **DNSDB / Farsight passive DNS** *(paid — optional)*. **[issue]**

### New IOC types
- [ ] **Email** — EmailRep, HaveIBeenPwned breach check. **[issue]**
- [x] **ASN** — `AS12345` / `ASN12345` / `as12345` recognised as new IOC type. Enriched via bgpview.io free API: name, country, RIR, allocation date, traffic estimation, email/abuse contacts. Info-only score (doesn't push composite tier — analysts read fields directly).
- [ ] **Bitcoin / crypto wallet** — OFAC sanctions list, basic chain analytics. **[issue]**
- [ ] **TLS fingerprint** — JA3 / JA3S matching against known-bad lists. **[issue]**
- [ ] **YARA hash match** — auto-detect malware family from sample/hash. **[issue]**

---

## v0.5 — Sandboxing & Detection Rule Generation

### Sandbox expansion
- [ ] **ANY.RUN** integration. **[issue]**
- [ ] **Hatching Triage** — fast, free academic tier. **[issue]**
- [ ] **Cuckoo Sandbox** (local instance). **[issue]**
- [ ] **VMRay** *(commercial — optional)*. **[issue]**

### Auto-generated detection content
- [ ] **Sigma rule** from enriched IOC. **[issue]**
- [ ] **YARA rule** from sample hash + sandbox strings. **[issue]**
- [ ] **Snort / Suricata rule** from network IOC. **[issue]**
- [ ] **Splunk SPL search** template. **[issue]**
- [ ] **KQL search** for Microsoft Sentinel. **[issue]**
- [ ] **Elastic detection query**. **[issue]**

---

## v0.6 — Smart Features (analyst intelligence)

- [x] **DGA detection** — entropy + bigram improbability + consonant-run scoring (domain IOCs)
- [x] **NRD flag** — newly registered domain via WHOIS creation_date → 4 buckets (fresh/nrd/recent/mature)
- [x] **Typosquatting / homograph detection** — confusable-aware Damerau-Levenshtein vs `WATCHLIST_DOMAINS` env (rn→m, 1→l, 0→o, etc.)
- [ ] **Pivot suggestions** — given IP, surface related domains via PDNS / cert overlap. **[issue]**
- [x] **Scoring calibration pass** — VirusTotal now scores the detection *count* (`>=3 → 65`, `>=6 → 85`, `>=20 → 95`; `suspicious` at half weight) instead of `malicious/total_engines`, which turned a 5/94 verdict into a 5; EPSS now takes `max(probability, percentile_bucket)` because raw EPSS probabilities are tiny by construction (the 90th percentile was scoring 3); the `Heuristics` composite keeps its strongest sub-signal rather than averaging (a mature-domain `nrd_check` score of 0 used to cancel out a confirmed typosquat); and offset-aware WHOIS dates no longer raise `TypeError` — that exception was swallowed by the orchestrator's `gather`, silently dropping both the WHOIS source and the NRD heuristic that reads its payload (2026-10-30)
- [ ] **Composite combiner rewrite** — replace the weighted mean in `calculate_final_risk` with roles: curated blocklist hits set a score *floor*, reputation sources combine via noisy-OR over the sources that actually returned data, context flags (Tor / VPN / domain age / cert volume) become a bounded modifier, GreyNoise RIOT + allowlist act as suppressors. Today a Feodo-listed live C2 scores **17/100 (Safe)** and a MalwareBazaar-confirmed hash **55/100 (Medium)** because every quiet source votes 0 at full weight; `Critical` is unreachable in practice. Prototyped: the same two cases land at 90. **Blocked on a decision**: add `score_v2` alongside the current field, or recompute every stored score (breaks watch-mode deltas and history sparklines). See the "Known limitation" note in `ARCHITECTURE.md`. **[issue]**
- [ ] **Labelled evaluation set** — ~500 malicious (fresh abuse.ch Feodo / URLhaus / ThreatFox) + ~500 benign (Tranco top-10k, cloud/CDN ranges) with precision/recall per tier cut-off, per-source ablation, and a CI regression gate over a frozen cache snapshot. Without it every weight in `SOURCE_WEIGHTS` is a guess. **[issue]**
- [ ] **Benign evidence as a suppressor** — GreyNoise RIOT and a Tranco-rank check currently score `0`, which in a mean cannot dampen anything; they should actively pull the composite down. **[issue]**
- [x] **Reverse DNS** lookup on every IP — new `modules/rdns.py` info-only source ('rDNS'); stdlib `socket.gethostbyaddr` with 3s timeout snapshot/restore; PTR + aliases surface in CLI summary and dashboard.
- [x] **Suspicious TLD scoring** — `tld_check` heuristic: rightmost-label match against curated high-abuse list (.zip/.top/.xyz/.tk/.surf/.click/...) → 60; medium-abuse list (.info/.biz/.online/.site/...) → 30; neutral TLDs return None. Wired into domain heuristics composite next to NRD / DGA / typosquat / IDN.
- [x] **First-seen / IP age** from PDNS data — new `modules/pdns.py` info-only source ('PDNS') backed by Mnemonic free PassiveDNS (no auth, 10s timeout, 5/min rate-limit bucket); surfaces `first_seen`, `last_seen`, `age_days`, `record_count`, top-5 `rrnames` in the CLI summary + dashboard IP-core panel; pure info-only, never pushes the composite score; CIRCL secondary path stubbed via env placeholders for a future v2 (2026-05-17)
<!-- Moved to Done 2026-05-14 — LLM summary (local Ollama, --summary flag) -->

- [ ] **Auto-tag with MITRE ATT&CK** technique mapping based on observed behavior. **[issue]**

---

## v0.7 — Case Management & Workflow

- [x] **Tags + cases** — `shadowscope tag <ioc> --tag=phishing --case=campaign-x --note="ATO landing"`, `shadowscope cases [--case=name]`. New `ioc_tags` table; idempotent under UNIQUE constraint; remove via `--remove`.
- [x] **Notes per IOC** — `--note` flag on `tag` subcommand upserts on conflict.
- [x] **History view** — `shadowscope history <ioc> [--source X]` shows every cached enrichment per source with a Unicode-block sparkline of score progression.
- [x] **Allowlist** — `ALLOWLIST_CIDRS` + `ALLOWLIST_DOMAINS` env vars short-circuit the enrichment pipeline for org-internal IPs / domains / URLs (subdomain-aware, IPv4+IPv6 CIDR support)
- [x] **Watch mode** — `shadowscope watch [--case=name] [--threshold=N] [--webhook=URL] [--json]` re-enriches every IOC (or just one case), diffs vs stored `last_score`, emits deltas above the threshold to stdout / webhook. Cron-friendly with `--json` (one event per line).
- [x] **Multiple workspaces** — `--workspace=name` flag (or `SHADOWSCOPE_WORKSPACE` env) routes the SQLite cache + tags + history at `ioc_tool/data/ioc-<name>.db`. Default workspace stays at `ioc.db` for backwards compat. `shadowscope workspaces` lists every DB on disk with row counts.
- [x] **Compare two IOCs** — `shadowscope diff <ioc1> <ioc2>` side-by-side module-score table with per-source delta column.
- [x] **Risk score history graph** — Unicode-block sparkline column inside the `history` subcommand (9-level bucketing, 0-100 → ` ▁▂▃▄▅▆▇█`).
- [x] **Source agreement matrix** — `consensus_summary()` in output module: counts flagged vs missed across opinion sources (excludes Shodan / IPinfo / crt.sh / Heuristics / Allowlist); 4-tier consensus (high ≥70%, medium ≥40%, low >0, none); surfaces in Markdown reports

---

## v0.8 — Integrations (push to your stack)

### Case management
- [ ] **TheHive + Cortex** — push enriched IOC as observable + run as Cortex analyzer. **[issue]**
- [ ] **MISP** — push attribute to event. **[issue]**
- [ ] **ServiceNow** — open incident ticket from Critical score. **[issue]**

### SIEM / log pipelines
- [ ] **Splunk HEC** forwarder. **[issue]**
- [ ] **Elastic / Logstash** output. **[issue]**
<!-- Moved to Done 2026-05-17 — Generic webhook (`shadowscope enrich --webhook=URL`, env fallback `SHADOWSCOPE_WEBHOOK_URL`) -->

### Chat / notification
- [ ] **Telegram bot** — alert on Critical (hooks into existing homelab Telegram). **[issue]**
- [ ] **Slack bot** — slash command `/scope 1.2.3.4`. **[issue]**
- [ ] **Discord bot**. **[issue]**
- [ ] **Email report** (SMTP). **[issue]**

---

## v0.9 — UI Surfaces

- [x] **Streaming dashboard enrich** — new SSE endpoint `GET /api/ui/enrich/stream` yields per-source `module` events as each source completes (via `asyncio.as_completed`) instead of blocking on the slowest. Dashboard's `onEnrich` consumes the stream through `shadowscopeFetchStream` (fetch + manual SSE parsing, preserves the bearer token EventSource can't carry) and renders an instant skeleton card with `landed/total` source progress until the `final` event lands. Same UI-shaped payload as `/api/ui/enrich`, so the reshape path stays identical. Also tightened tail-latency caps: `crt.sh` 20s → 10s, ASN 15s → 10s. New helpers in `core/enrich.py`: `enrich_ioc_stream` async generator, `_build_enrich_tasks` + `_finalize_enrich` extracted so the blocking and streaming paths share the same fan-out (2026-05-19)
- [ ] **GraphQL API** *(optional)*. **[issue]**
- [ ] **TUI** — full-screen terminal UI with `textual`. **[issue]**
- [ ] **Browser extension** — right-click any IP/domain → enrich popup. **[issue]**
- [ ] **VS Code extension** — hover any IP in code/logs → tooltip with score. **[issue]**
- [ ] **Burp Suite extension** — enrich findings inline. **[issue]**

---

## v1.0 — Packaging & Distribution

- [x] **PyPI package** — `pyproject.toml` ships a buildable wheel via `setuptools.build_meta`: dependencies pinned (`requests`, `rich`, `python-dotenv`, `python-whois`, `fastapi`, `uvicorn[standard]`), optional `dev` extras, package-data carries `web/static/**/*` and `.env.example` (the earlier `web/static/*` glob shipped `index.html` only — blank dashboard on pip installs; fixed 2026-10-29), console_scripts entry `shadowscope = ioc_tool.main:main`. Verified locally: 100 KB wheel, 24 modules, entry point + static files included. Upload to PyPI is a separate `twine upload` step.
- [x] **pipx install** docs — `pipx install git+https://github.com/Raizer1996/Shadow-Scope.git` works today; config + data move to a per-user dir for installed copies (`core/paths.py`, `SHADOWSCOPE_HOME` override) (2026-10-29)
- [x] **Windows install** — `scripts/install-windows.ps1` (+ `.cmd` wrapper): per-user venv under `%LOCALAPPDATA%\ShadowScope`, launcher on user PATH, `.env` from template with placeholders blanked + ACL to current user, `-DryRun`, `-Uninstall [-Purge]`. UTF-8 stdio on Windows, BOM/UTF-16-aware `-f` IOC files. CI: `windows-latest` job runs pytest + installs/uninstalls via the script + serves the dashboard; `package` job asserts the wheel carries dashboard assets (2026-10-29)
<!-- Moved to Done 2026-05-14 — Docker image (multi-stage python:3.12-slim, non-root, healthcheck) -->
<!-- Moved to Done 2026-05-14 — Docker Compose stack (Redis backend deferred — single-container SQLite is sufficient for current scale) -->
- [ ] **Kubernetes Helm chart**. **[issue]**
- [ ] **Demo GIF / asciinema** in README. **[issue]**
- [x] **SemVer + CHANGELOG.md** — Keep-a-Changelog format documenting v0.1 → v0.7

---

## v1.1+ — Architecture / scaling

- [ ] **Redis cache backend** (replaces SQLite for multi-process / API server mode). **[issue]**
- [ ] **PostgreSQL backend** (long-term history, multi-user). **[issue]**
- [ ] **Celery / RQ task queue** for distributed enrichment. **[issue]**
- [ ] **Plugin loader** — auto-discover `ioc_tool/modules/*.py` via `importlib`; no edits to `enrich.py` needed. **[issue]**
- [x] **Per-source rate-limit handler** — new `core/ratelimit.py` token-bucket registry (per-source defaults for VT/AbuseIPDB/Shodan/OTX/URLscan/Pulsedive/GreyNoise/AbstractAPI/Censys/IPQS, override via `RATELIMIT_<KEY>=cap/period` env, disable via `RATELIMIT_<KEY>_DISABLE=1`). New `core/http.py` wraps `requests` with bucket gating + single 429 retry honouring `Retry-After`. VT module migrated as the reference conversion.
- [x] **Pivot index** — denormalised `enrichment_fields` side table populated on insert + one-shot backfill at init. Pivot lookups for `kind in (tag, malware, family, registrar)` switch from full-scan LIKE on `enrichments.data` to indexed `(kind, value)` join. New `shadowscope cache reindex` subcommand for manual rebuild. (Future enhancement #3 from session_state.md)
- [x] **True delta history** — `score_history(ioc_id, score, recorded_at)` snapshot table populated by `update_last_score` on every enrich. New `GET /api/ui/score_history/{value}?limit=N` endpoint returns chronological points for the Watch tab's score-over-time graph. (Future enhancement #1 from session_state.md)
- [x] **SSE event stream** — new in-process `eventbus` (sync `publish` + async `subscribe` with drop-oldest backpressure). `update_last_score` publishes `score` events; new `GET /api/ui/events` streams them as `text/event-stream` with 25s heartbeat. Replaces the 8s Watch-tab poll. (Future enhancement #2 from session_state.md)
- [x] **Provider failover / fallback** — VT → OTX on 429. `core/http.py` records throttled sources in a per-task `rate_limited_ctx` ContextVar; `core/enrich.py` post-fan-out hook (`_apply_vt_otx_failover`) stamps `fallback_used: 'otx'` on the VT entry and (defensively) runs OTX inline if it wasn't a planned source. Composite score formula untouched — annotation is transparency-only. Env opt-out: `SHADOWSCOPE_FAILOVER_DISABLE=1`. (2026-05-17)

---

## v1.2+ — Security hardening

- [ ] **Encrypt cache DB** — sqlcipher / PostgreSQL TDE. **[issue]**
- [ ] **TOR / proxy outbound** — anonymize source IP when querying suspicious actors' infra. **[issue]**
- [ ] **HashiCorp Vault** integration for key storage. **[issue]**
- [ ] **Audit log** — who queried what, when, from where (for shared instances). **[issue]**
- [ ] **API key rotation reminder** — flag keys older than N days. **[issue]**
- [ ] **TLP marking** on output (TLP:WHITE / GREEN / AMBER / RED). **[issue]**
- [ ] **SAML / SSO** for web dashboard mode. **[issue]**

---

## 🎯 High-priority subset (recommended first beyond v0.2)

If pursuing one milestone at a time, these give the biggest SOC bang-per-buck:

1. **abuse.ch suite** (URLhaus + ThreatFox + MalwareBazaar) — no API key, fresh feeds
2. **GreyNoise** — instant FP killer for IP triage
3. **URLscan.io** — phishing-case gold
4. **IOC defang/refang + paste-text extraction** — daily-driver UX win
5. **JSON output + Telegram alert** — wires ShadowScope into existing homelab stack
6. **CVE + EPSS + KEV** — covers vuln triage, not just IOC enrichment

---

## Done

- [x] **SSLBL list download fixed** (2026-12-19) — the module asked for a JSON file abuse.ch never served (404), so the certificate list was never on disk. It now downloads `sslblacklist.csv`, parses it and keeps the same local file; a bad answer no longer replaces a good list.
- [x] **WHOIS → RDAP** (2026-12-19, from the usage review) — `modules/rdap.py`: registry lookup over HTTPS via the IANA bootstrap table, answer mapped onto the WHOIS record's keys; python-whois stays as the fallback for TLDs without RDAP. `SHADOWSCOPE_RDAP=off` to skip.
- [x] **MCP `context` line** (2026-12-19, from the usage review) — the compact MCP result carries the dashboard's CONTEXT facts as one string, so "what is this" no longer needs `verbose=true`. `web/_synthesis.py` `context_bits()` + `families()`. Also fixed: the dashboard line never showed a domain's registrar.
- [x] **`enrich --only`** (2026-12-19) — ask only the named sources; the others contribute their last stored answer and are not contacted, local checks always run, the composite covers all of it. `enrich.SOURCE_NAMES` is the list of names (a test keeps it equal to what the pipeline plans). CLI `--only`, MCP `enrich_ioc(only=)`; not on the dashboard or the REST API.
- [x] **LLM checkbox only when a model is there** (2026-12-19, from the usage review) — `llm.state()` probes the Ollama model list; the dashboard hides "LLM verdict" unless the server answers and the configured model is installed. Kept on purpose: `--summary` and `summary=true`.
- [x] **MCP `record` tool** (2026-12-19, from the usage review) — `record(ioc, verdict, note, case)` replaces `set_verdict`, `add_note` and `assign_case`; validates first, writes all or nothing, returns the indicator's current verdict, case and notes. Open: the review's "about eight tools" would also fold the read tools.
- [x] **Whole-word search, deep opt-in** (2026-12-19, from the usage review) — a search word matches text as a whole word (SQLite function `ss_word` behind a `LIKE` pre-filter; `*` at an end lifts it), an indicator still by any part; the raw-source-text scan (`deep`) defaults to off in the dashboard, API and MCP.
- [x] **Delete an indicator** (2026-12-19, from the usage review) — `database.delete_ioc` removes one indicator with its source answers, search index rows, notes, tags and case membership, score history, watch entry and verdict in one transaction; reachable as `shadowscope cache delete`, the dashboard's Analyst section, `DELETE /api/ui/ioc` and MCP `delete_ioc` (needs `confirm=true`). Block/allow entries stay.
- [x] **`triage` command** (2026-12-19, from the usage review) — `shadowscope triage <file|->` and the MCP tool `triage(text)` rank the indicators of a log or report from local data only (own lists, Feodo / SSLBL / Tor / KEV, the offline feeds, the cache): seen-count, score, tier and `block` / `watch` / `ignore` / `unknown` with the evidence; internal indicators skipped; missing or old local data named. `--live` is the explicit second step. `feeds update` now also refreshes the four small lists. Open: a pipeline-wide `enrich --offline`, and folding the MCP write tools into fewer.
- [x] **Offline feeds** (2026-12-19, from the usage review) — local copies of the URLhaus (`recent.csv`) and ThreatFox (`full.csv.zip`) dumps in `data/feeds.db` (`core/feeds.py`): `shadowscope feeds update|status`, daily background refresh in the server and the MCP server, and both sources read the copy when their query API does not answer. The download address holds the Auth-Key and is never logged or stored.
- [x] **Dashboard deep link** (2026-12-19) — `/ui#ioc=<value>` opens a stored indicator from the local cache (`GET /api/ui/cached`); an indicator that is not cached waits in the input bar and is never looked up by the link itself.
- [x] **Empty tabs hidden** (2026-12-19, from the usage review) — Watch / Cases / Lists stay out of the tab strip while they hold nothing (`GET /api/ui/tabs` counts, "+ MORE" menu, shortcuts unchanged, shown again on a failed read).
- [x] **Dead parts removed** (2026-12-19, from the usage review) — CLI: `analyze` with its three sandbox upload modules, `tag`, `workspaces` and `--workspace` (a set `SHADOWSCOPE_WORKSPACE` now stops the CLI and the MCP server with a message, `database.removed_workspace_problem`), the interactive menu and the start-up banner. Dashboard: LIVE ticker gone; 137 unused CSS rules pruned.
- [x] **First-screen layout + one Indicators tab** (2026-12-19, from the usage review) — indicator page opens with verdict line, context line (`enrichContextBits`) and evidence table; everything else in `Fold` sections mounted on open. Batch, Search and the Watch history feed merged into `IndicatorsView` (`/api/ui/search` + `AddIndicatorsPanel` + `change` / `min_change` in `core/search.py`); Watch is the watchlist only.
- [x] **Vendored dashboard assets** (2026-12-19, from the usage review) — React, ReactDOM, Babel standalone, Leaflet and JetBrains Mono ship in `web/static/vendor/` (`manifest.json` with source + SHA-384, licences, checked by `tests/test_dashboard_assets.py`): the dashboard works offline and loads nothing from unpkg or Google Fonts. Map tiles from OpenStreetMap are opt-in ("street map" switch; a plain grid otherwise). `/static/*` is served `Cache-Control: no-cache` (`api._RevalidatedStatic`).
- [x] **Source tiers** (2026-12-19, from the usage review) — `enrich.SCARCE_SOURCES` (VirusTotal, Censys) run behind a per-indicator `_SpendGate`: VirusTotal is skipped once the free sources say Critical, Censys is asked only from Medium up; `held` on the result + `iocs.last_held`; `--deep` / `deep=true` / `SPEND_POLICY=full`; `_SpendTurns` keeps the batch spend order. Shodan stays tier 1 (no quota entry in `core/usage.py`)
- [x] **Spend order + `--wait`** (2026-12-19, from the usage review) — `enrich.SPEND_PRIORITY` (hash, URL, IP, e-mail, domain) orders a batch and the queue at an empty bucket (`ratelimit.priority_ctx`, priority heap in `Bucket.acquire`); `--wait` / `wait=` queues for rate-limited sources (`http.patience_ctx`), 4 indicators at a time, with progress. Next from the same review: source tiers (scarce sources only when the free ones are inconclusive)
- [x] **Built-in brand list for look-alikes** (2026-12-18, from the usage review) — `heuristics._BUILTIN_BRANDS` (about 70 names) checked per hyphen-separated token with strict rules (visual substitution 95, one edit from an 8+ letter brand 60, brand + credential word 60); `WATCHLIST_BUILTIN=0` turns it off; the user's `WATCHLIST_DOMAINS` keeps the looser rules. Closes the scoring batch of the review
- [x] **Unknown tier + class labels** (2026-12-18, from the usage review) — zero reputation records and a score under 20 reads Unknown, not Safe (`score.count_opinions`, `risk_tier(score, opinions)`, `iocs.last_opinions`); `core/classify.py` labels what an indicator is (Tor exit, scanner, resolver, CDN, cloud ...) with evidence, on every output surface; replaces the dashboard's word-search "CDN-fronted" chip. Next from the same review: a built-in brand list for look-alike checks
- [x] **Score calibration: OTX, URLhaus, URL host floor** (2026-12-18, from the usage review) — OTX pulses and free-text adversaries are a soft vote, OTX whitelist / popularity validation is honoured; URLhaus host listings are scored by online status and recency instead of a flat 80; a URL takes its host's composite as a floor (`Host` module, `via_host`, `URL_HOST_FLOOR`); detail lines carry the evidence. Next from the same review: an Unknown tier, class labels (Tor exit / scanner / CDN / resolver) separate from the score, a built-in brand list for look-alike checks
- [x] **Extractor: internal, junk, CVE/ASN, one lookup per file** (2026-12-18, from the usage review) — internal addresses and names never reach a provider (`core/internal.py`, built into the allowlist short-circuit); version numbers and more file names are not indicators; no mailbox invented from " at " in prose; CVE ids and AS numbers extracted from text; a URL's host listed as its own indicator; MD5 / SHA-1 of a file folded into its SHA-256; everything left out is returned as `ignored` with a reason

- [x] **Generic webhook** — `shadowscope enrich --webhook=URL` POSTs each enrichment dict as JSON to an external receiver (SIEM intake / ticketing / IR pager). Falls back to `$SHADOWSCOPE_WEBHOOK_URL`; soft-fails on transport / non-2xx errors (stderr warning, exit code stays 0); rate-limited via the shared `webhook` bucket (10/sec); 5 s timeout; reused by `shadowscope watch --webhook` through the shared `core.http.post_webhook` helper (2026-05-17)
- [x] Repo hygiene — gitignore binaries / cache / debug scripts (2026-05-14)
- [x] `.env.example` ↔ README sync (2026-05-14)
- [x] GitHub-ready docs scaffold — CLAUDE.md, docs/, LICENSE, CONTRIBUTING, CI workflow, smoke tests (2026-05-14)
- [x] Full feature backlog brainstormed and structured (2026-05-14)
- [x] Argparse subcommands — `enrich`, `analyze`, `shodan`, `show` replace `-1/-2/-3` (2026-05-14)
- [x] Pinned `requirements.txt` versions + added `requirements-dev.txt` (pytest, ruff, responses) (2026-05-14)
- [x] IOC defang / refang — auto-refang input in parser, optional `--defang` flag for output (2026-05-14)
- [x] Pytest mocking — `responses` lib intercepts every module HTTP call; tests run offline in <1 s (2026-05-14)
- [x] JSON output (`--json`) for SIEM ingest (2026-05-14)
- [x] CSV output (`--csv`) for spreadsheet handoff (2026-05-14)
- [x] IOC extraction from text — `enrich --text "blob"` / `enrich -` pipe-mode pulls IPs/domains/URLs/hashes/emails from prose and enriches each (2026-05-14)
- [x] abuse.ch URLhaus — malicious URL / host enrichment, no API key required (2026-05-14)
- [x] GreyNoise — Community API IP classification (noise vs targeted, huge SOC FP killer) (2026-05-14)
- [x] abuse.ch ThreatFox — fresh IOC feed across IP/domain/URL/hash, no API key required (2026-05-14)
- [x] abuse.ch MalwareBazaar — hash → sample + malware family classification, no API key required (2026-05-14)
- [x] AlienVault OTX — community pulse / threat-actor reports across IP/domain/URL/hash (free API key) (2026-05-14)
- [x] URLscan.io — historical scan search (screenshots + verdicts) across IP/domain/URL, optional free API key (2026-05-14)
- [x] Async enrichment — `core.enrich` now runs every applicable source in parallel. Implemented via `asyncio.to_thread()` — modules stay sync, parallelism via thread-pool gather (zero module rewrites, all 119 existing tests stay green). ~9× wall-clock speedup on multi-source IP queries (2026-05-14)
- [x] REST API server — `shadowscope serve` exposes enrichment as HTTP via FastAPI + uvicorn. Endpoints: `/`, `/health`, `/enrich`, `/enrich/bulk` (concurrent), `/extract`, `/show`, `/sources`. Bearer-token auth via `SHADOWSCOPE_API_TOKEN` (off when unset), configurable CORS via `SHADOWSCOPE_CORS_ORIGINS`. Thin layer over `enrich_ioc_async` — zero core changes (2026-05-14)
- [x] Web dashboard — minimal terminal-themed HTML/CSS/JS at `/ui`, served from `ioc_tool/web/static/`. Single-page, no SPA framework, no build step, no CDN deps. Auto-classifies input (single IOC / bulk list / prose blob → `/enrich`, `/enrich/bulk`, `/extract`). Drill-down per-source details, color-coded risk tiers, live `/sources` panel. Token via `?token=<v>` query string for iframe embeds — in-memory only, never persisted. Iframe-embeddable into homelab secops dashboard (2026-05-14)
- [x] CVE IOC type — NVD CVSS v3.1 + EPSS exploit probability + CISA KEV (Known Exploited Vulnerabilities) catalog. New `cve` type in `parser.detect_type` (uppercase-canonicalised), three new modules (`nvd.py`, `epss.py`, `kev.py`), KEV catalog cached daily at `ioc_tool/data/cisa_kev.json`, six new CSV columns (`nvd_cvss`, `nvd_severity`, `epss_score`, `epss_percentile`, `kev_in_catalog`, `kev_ransomware`). No new API keys required (2026-05-14)
- [x] **LLM summary** — natural-language 2-3 sentence verdict via local Ollama. New `ioc_tool/core/llm.py` (model-agnostic `_build_prompt` + `summarize`), top-level `--summary` CLI flag (works on `enrich` and `show`, plus JSON/CSV output), `?summary=true` query param on `/enrich`, `/enrich/bulk`, `/extract`. Bulk summarisation parallelised via `asyncio.to_thread`. Configurable via env `OLLAMA_BASE_URL` (default `http://localhost:11434`) + `OLLAMA_MODEL` (default `llama3.2`). Optional feature — Ollama unreachable → `summarize()` returns `None`, ShadowScope keeps working. Dashboard exposes a global "Include LLM verdict" checkbox; verdicts render below each row (2026-05-14)
- [x] **Docker image** — multi-stage `python:3.12-slim` Dockerfile at repo root, runs as non-root `shadowscope` user, stdlib `/health` healthcheck, EXPOSE 8765. `.dockerignore` ships only `ioc_tool/` + `requirements.txt`. Default `CMD` launches the FastAPI server (2026-05-14)
- [x] **Docker Compose stack** — `docker-compose.yml` at repo root with a single `shadowscope` service, `shadowscope-data` named volume persisting `/app/ioc_tool/data` (SQLite cache + CISA KEV snapshot), env passthrough for every API key + auth/CORS, `host.docker.internal:host-gateway` extra_host so the container reaches the host's Ollama on Linux. Redis backend deferred — single-container SQLite is sufficient for current scale (2026-05-14)
