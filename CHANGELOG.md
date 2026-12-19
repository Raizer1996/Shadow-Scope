# Changelog

All notable changes to ShadowScope. Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [SemVer](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **MCP results carry a `context` line.** The compact `enrich_ioc` /
  `enrich_many` / `extract_and_enrich` / `show_cached` result used to
  say what the sources scored but not what the indicator *is*; that
  took a `verbose=true` call (tens of kilobytes for an IP). It now has
  one line with the dashboard's CONTEXT facts: city, country, network
  and reverse name for an IP; registrar and age for a domain; file
  name, type and size for a hash; CVSS, EPSS and KEV for a CVE; the
  linked malware family. Host names in it are defanged with
  `defang_output=true`. Built by `_synthesis.context_bits()`.
- **`enrich --only <sources>`: ask just the sources you name.**
  `shadowscope enrich <ioc> --only virustotal,otx` contacts only those
  sources (a named scarce source is asked even when the spend rules
  would hold it back). Every other source contributes its last stored
  answer, whatever its age, and is not contacted; the checks done on
  this machine (Tor, Feodo, SSLBL, KEV, URL and e-mail structure) always
  run: they never send the indicator, though a stale public list may be
  downloaded again. The score is computed over all of it, so a one-source refresh
  never replaces the stored score with a one-source score. The result
  lists the named sources under `only`. An unknown name stops the run
  before any lookup. Also on the MCP tool: `enrich_ioc(only="...")`.
- **Delete an indicator.** Until now a stored indicator could only lose
  its source answers (`cache clear --ioc`); the row, its notes, verdict,
  case membership, score history and watch entry stayed for good.
  `shadowscope cache delete <ioc>` (asks first, `--yes` to skip), the
  dashboard's Analyst section (**DELETE INDICATOR**, asks twice),
  `DELETE /api/ui/ioc?ioc=` and the MCP tool `delete_ioc(ioc, confirm)`
  (reports what would go until `confirm=true`) remove all of it in one
  transaction. Block/allow list entries are rules about a pattern and
  are kept. It cannot be undone.
- **`shadowscope triage <file|->`: rank a pile of indicators from local
  data only.** Paste a log, an alert or a report: every indicator is
  counted, internal addresses and names are skipped, and the rest is
  checked against your block/allow lists, the downloaded lists (Feodo,
  SSLBL, Tor exits, CISA KEV), the offline URLhaus and ThreatFox feeds
  and the cache. The top ten (`--top N`, `0` = all) come back ranked by
  score and by how often they occur, each with one word: `block`
  (score 60+), `watch` (20-59), `ignore` (allowlisted, or looked up
  before and Safe) or `unknown` (no local data: not a clean bill), and
  the evidence behind it. Nothing is sent, downloaded or written. Local
  data that is missing or old is named in the summary instead of being
  counted as "no hit". `--live` is the explicit second step: it looks
  the shown indicators up at the providers and ranks again. Also
  `--json`, `--defang`, and an MCP tool `triage(text)` (local only).
- **`shadowscope feeds update` prepares all local data.** With no feed
  named it now also refreshes the four small keyless lists (Feodo,
  SSLBL, Tor exits, CISA KEV), which until now were only downloaded by
  a live lookup; `feeds status` lists them too.
- **Offline feeds.** The URLhaus and ThreatFox database dumps can be kept
  on this machine (`core/feeds.py`, stored in `data/feeds.db`): URLhaus
  `recent.csv` (URLs added in the past 30 days) and ThreatFox
  `full.csv.zip` (every current indicator). `shadowscope feeds update`
  downloads them, `shadowscope feeds status` shows what is there and how
  old; the dashboard server and the MCP server keep them fresh in the
  background (once a day, `SHADOWSCOPE_FEEDS=auto|manual|off`). When the
  URLhaus or ThreatFox query API does not answer (no key, rate limit,
  timeout, error) the lookup now reads the local copy instead of
  reporting nothing; an API answer still wins. The download needs
  `ABUSECH_AUTH_KEY`, which abuse.ch puts in the download address: that
  address is never logged, stored or shown, and a failed update reports
  a short reason only. Feed state is listed in `/api/ui/sources` and the
  MCP `list_sources` tool.
- **Dashboard deep link.** `http://127.0.0.1:8765/ui#ioc=<indicator>`
  opens that indicator's page from the local cache, so other tools can
  link straight to it (defanged values work). A link only reads: an
  indicator you have not looked up yet is put in the input bar and
  waits for ENRICH, so opening a link never sends anything to a
  provider. New endpoint `/api/ui/cached` returns one stored indicator.
- **Dashboard works offline; opening it contacts no other host.** React,
  ReactDOM, Babel, Leaflet and the JetBrains Mono font were loaded from
  unpkg and Google Fonts on every visit: with no internet the page was
  blank, and both services saw each visit. The same files (byte-for-byte,
  hashes recorded in `web/static/vendor/manifest.json` and checked by a
  test, licences included) now ship with the app and are served from
  `/static/vendor/`. Adds about 4.5 MB to the repository and the package.
- **Street-map tiles are opt-in.** The Network Geo map loaded tiles from
  OpenStreetMap for every IP with coordinates, which told that service
  roughly where the looked-up address is. The map now draws a plain grid
  with the same markers, and a "street map" switch on the panel turns the
  tiles on (remembered per browser).

- **Source tiers.** Scarce sources are asked only when the answer can
  still matter. VirusTotal (4 a minute, 500 a day) waits for the free
  sources and is skipped when they already put the indicator in
  Critical. Censys (monthly quota) is asked only for an IP that scores
  Medium or higher. A fresh cached answer is always used. What was left
  out is listed under `held` on the result (CLI note, MCP, REST, report,
  a "NOT ASKED" chip and radar label on the dashboard) and is not
  counted as a failure. `--deep` / `deep=true` / the dashboard's
  "ask them" button ask everything for one lookup; `SPEND_POLICY=full`
  does so always. Watchlist re-checks always ask everything.
  Trade-offs: a lookup that needs VirusTotal takes about one round-trip
  longer, and a score inside Critical can be lower than a full run
  would give (same tier).
- **Spend order.** VirusTotal's free tier is 4 lookups a minute, and a
  batch used to hand them to whichever indicator came first. A batch now
  starts hashes and URLs first, then IPs, e-mail addresses and bare
  domains, and the rate limiter serves its queue in the same order. When
  a batch is larger than the quota, the indicators that come back
  `rate_limited` are the ones that needed the lookup least. Results are
  still returned in input order. Applies to the CLI, the MCP bulk tools
  and the REST `/enrich/bulk` and `/extract` endpoints.
- **`--wait`.** Queue for rate-limited sources instead of giving up after
  30 s. A batch then runs 4 indicators at a time and finishes complete
  rather than degraded, at about a minute per four VirusTotal lookups,
  with a progress count. After a rate-limited run without it the CLI now
  says so and names the flag.

- **Built-in brand list for the look-alike check.** `WATCHLIST_DOMAINS` is
  empty on a fresh install, so the check never ran: a host such as
  `secure-paypa1-login` matched nothing. About 70 of the most imitated
  names are now built in, compared locally (never looked up), against the
  label and each hyphen-separated part of it. Flags: a visual substitution
  (`paypa1`, `rnicrosoft`) 95; one edit from a long brand (`facebok`) 60;
  the brand beside a credential word (`apple-id-verify`,
  `microsoft-login`) 60. Weighted 0.5 like every heuristic, so 48 Medium
  and 30 Low on their own. URLs inherit it through the host floor, e-mail
  addresses through their domain. Your own watchlist keeps its looser
  rules. `WATCHLIST_BUILTIN=0` turns the list off.

- **Unknown tier.** A score below 20 used to read "Safe" even when no
  reputation source had a record of the indicator: an unregistered
  look-alike domain, a hash nobody has seen, or a run where every source
  was rate-limited. It now reads **Unknown**. Results carry `opinions`
  (how many reputation sources have a record) and `risk_tier`; the count
  is stored so search, reports, `show_cached` and the timeline agree.
  Scores do not change, and tiers from 20 up are untouched. The CLI and
  Markdown export add "not the same as safe"; the dashboard draws it grey
  and can filter on it.
- **Class labels** (`classes` on every result): what the indicator is, kept
  apart from how bad it is. Tor exit, VPN, proxy, privacy relay, public
  DNS resolver, internet scanner, common business service, CDN edge, cloud
  hosting, popular site, whitelisted. Each carries the evidence behind it.
  Never changes a score. Shown as dashboard chips, a `Class:` line in the
  CLI and Markdown, plain labels in compact MCP output.

### Fixed

- **SSLBL list never downloaded.** The module asked abuse.ch for
  `sslblacklist.json`, a file that does not exist (404), so the list of
  malicious TLS certificates was never on disk: a listed SHA-1 scored
  nothing, `feeds status` said "not downloaded", triage reported the gap,
  and every SHA-1 lookup tried the download again. abuse.ch publishes
  that list as CSV only. `modules/sslbl.py` now downloads
  `sslblacklist.csv`, parses it (`parse_csv`) and keeps it in the same
  local file and shape as before, so scoring, triage and `feeds` need no
  change. An empty or unreadable answer no longer replaces a good list,
  and the file is written in one step. The certificate list does not say
  which server a certificate was seen on, so `dst_ip` / `dst_port` stay
  empty.
- **Internal indicators are never sent to a provider.** A private,
  loopback, link-local or CGNAT address, a single-label host, or a name
  under `.local` / `.corp` / `.lan` / `.internal` / `.home.arpa` used to be
  looked up like anything else (a private address in a pasted alert went to
  eight sources). They now short-circuit exactly like an allowlist hit
  (`allowlisted: true`, `reason: internal`), with no configuration, on every
  path: CLI, REST, dashboard, MCP. A rule in `ALLOWLIST_CIDRS` /
  `ALLOWLIST_DOMAINS` still wins and is the reason reported. The rule lives
  in the new `core/internal.py`.
- **Text extraction no longer invents or misreads indicators.**
  - `v7.12.3.4`, `version 1.2.3.4`, `build: 1.2.3.4` are version numbers,
    not addresses.
  - "send the report at example.com" is no longer turned into a mailbox:
    the spaced ` at ` rule now applies to a single indicator only
    (`refang(value, prose=True)` skips it). `[at]` and `(at)` still work
    in text.
  - More file names are rejected as domains (`verify.php`, `login.aspx`,
    `app.js`, `invoice.docx`, `setup.msi`, `disk.iso`, ...), and nothing
    from a URL's path or query can surface as a domain.
- **The dashboard's CONTEXT line never showed a domain's registrar.**
  It read `core.registrar`; the value sits under `core.registration`.
  The registration date now also falls back to VirusTotal's when WHOIS
  has none. Asset version 148.
- **Dashboard "CDN-fronted" chip** fired on any indicator whose raw
  payloads contained a provider's name anywhere, including a Tor exit
  whose pulses mentioned a CDN. It is now driven by the class labels.
- **Dashboard ran old scripts after an update.** Static files carried no
  `Cache-Control`, so a browser could keep using cached scripts against a
  newer API for hours. `/static/*` is now served `no-cache`: the browser
  asks before reusing a file, and an unchanged file costs one `304`.

### Removed

- **`analyze` and the three sandbox upload modules** (FileScan.IO,
  Hybrid Analysis, Joe Sandbox). It was the one command that sent a file
  off the machine, and it had no tests. Hash the file and enrich the
  hash instead (the dashboard's HASH FILE does it locally). The keys
  `FILE_SCAN_IO`, `HYBRID_ANALYSIS_API_KEY` and
  `JOE_SANDBOX_CLOUD_API_KEY` are no longer read; `/sources` no longer
  lists them.
- **`tag` command.** Cases, notes and verdicts replaced it. Cases are
  assigned in the dashboard or with the MCP `assign_case` tool; the CLI
  keeps `cases` for reading them. Stored tags and cases are untouched.
- **Named workspaces** (`workspaces`, `--workspace`,
  `SHADOWSCOPE_WORKSPACE`). For a separate database point
  `SHADOWSCOPE_HOME` at its own folder. If `SHADOWSCOPE_WORKSPACE` is
  still set, the CLI and the MCP server stop with a message that names
  the old `ioc-<name>.db` file rather than quietly using the default
  database. No workspace file is deleted.
- **Interactive menu and start-up banner.** `shadowscope` with no
  arguments prints the command list. The banner slept about two seconds
  and opened a connection to a public DNS server before every command;
  commands now start without either.
- **LIVE ticker** in the dashboard, and 137 style rules that no script
  used any more (old hero split, score block, watch feed, map panel,
  timeline zones).

### Changed

- **Text extraction finds CVE ids and AS numbers** (`CVE-2024-3400`,
  `AS15169`), not only when they stand alone on a line.
- **A URL's host is listed as its own indicator.** Reputation usually
  exists for the host, not for a URL nobody has seen; before, the host was
  dropped whenever a URL contained it.
- **Hashes of one file are looked up once.** An MD5 or SHA-1 written next
  to the SHA-256 of the same file (same line, or consecutive lines labelled
  `MD5:` / `SHA256:`) is not looked up; the strongest hash is. A plain list
  of hashes, one per line, is never merged.
- **Nothing is dropped silently.** `extractor.extract()` returns an
  `ignored` list (`{value, type, reason}` with `internal_address`,
  `internal_name`, `version_string` or `same_file` + `same_as`). It is
  returned by `POST /extract`, `POST /api/ui/extract` and the MCP tool
  `extract_and_enrich`, printed by `enrich --text` / `enrich -`, and
  counted in the Batch tab. `extract_iocs()` keeps its dict-only shape.
- **Domain registration data comes over RDAP; WHOIS is the fallback.**
  WHOIS on port 43 is plain text in a different layout per registry,
  and does not pass a web proxy. The `WHOIS` source now asks the
  domain's registry over RDAP (HTTPS + JSON), found through the IANA
  bootstrap file (kept locally for a week), so the domain goes to its
  own registry only. The record keeps its keys (`creation_date`,
  `registrar`, `name_servers`, ...) and gains `source: "rdap"` and
  `rdap_server`; dates are always naive-UTC ISO text. A registry's
  "not found" is a no-hit. TLDs without an RDAP service, and a
  registry whose service fails, still go through python-whois.
  `SHADOWSCOPE_RDAP=off` restores WHOIS only.
- **The dashboard's "LLM verdict" checkbox is shown only when it can
  work.** Ticked without a model behind it, it switched the lookup to
  the slower non-streaming path and added nothing. The server now asks
  the configured Ollama server for its model list (`llm.state()`: one
  short request, answer kept for a minute, no indicator or prompt sent)
  and reports `{available, server, model}` in `/api/ui/sources`.
  `available` needs both a server that answers and the configured
  model (`OLLAMA_MODEL`) installed on it. The CLI's `--summary` and the
  API's `summary=true` behave as before.
- **MCP: one `record` tool in place of `set_verdict`, `add_note` and
  `assign_case`.** `record(ioc, verdict, note, case)` writes down what
  was concluded in one call: a verdict (or `clear`), a note, a case (or
  `none` to take the indicator out of its case), any of them. With a
  verdict the note is stored as its reason; on its own it is added to
  the notes. Nothing is written when any part is not valid, and the
  answer shows the indicator's verdict, case and notes as they now are.
  The three old tools are removed: an MCP client or skill that names
  them must switch to `record`.
- **Search matches whole words, and the raw source text is opt-in.** A
  three-letter word used to match almost every row: `tor` found
  "vector", "monitor" and "history" anywhere in the stored provider
  answers. A search word now matches text only as a whole word (`tor`
  finds "Tor exit node" and `tor-exit`), while an indicator is still
  found by any part of it (`113.70`). A `*` at either end lifts the
  limit on that side (`emot*`, `*tor*`). `_`, `.` and `-` separate
  words. Searching the raw text of every stored source answer (`deep`)
  is now off unless asked for, in the dashboard (the **deep** pill),
  `/api/ui/search` and the MCP tool `search_cache`; the indexed source
  fields (malware family, registrar, tags) are always searched.
- **Watch, Cases and Lists tabs hide while empty.** They sit under
  "+ MORE" until something is in them, and appear in the strip as soon
  as you watch an indicator, create a case or add a list entry. The
  shortcuts `g w`, `g c`, `g l` always open them. New endpoint
  `/api/ui/tabs` returns the three counts.
- **Indicator page: the answer is on the first screen.** One IP used to
  be about four screens tall with the evidence table on the last one.
  The page now opens with a verdict line (score, tier, how many sources
  flag it and the strongest one), one line of context (place, network,
  reverse DNS, ports; registrar and age for a domain; CVSS, EPSS and KEV
  for a CVE) and the evidence table. Analyst tools, the radar, the map,
  type detail, history, screenshots and related indicators are collapsed
  sections that load only when opened and remember whether you left them
  open. On the seeded test IP: 3,007 px down to 852 px, evidence table
  from 2,337 px down to 406 px.
- **One Indicators tab instead of Batch, Search and the Watch history.**
  Three tabs listed the same indicators three ways. Indicators is one
  table of everything stored locally: search and filters (as Search had),
  "+ ADD INDICATORS" for pasting a list or importing STIX / CSV (as Batch
  had), and a `change` column with a `|Δ| ≥ 20` filter (what the Watch
  history showed), refreshed when a score is recorded. Watch keeps the
  watchlist. Keys: `g i` (`g b` and `g f` still go there). The search
  endpoint gains `min_change` and a `change` field per row; the MCP
  `search_cache` rows carry `change` too.
  Removed with the old layout: the animated score counter, the draggable
  two-column split, and the Batch table's "sources flagged" and
  heuristics columns (open the indicator to see them).

- **OTX: pulses are a soft vote, not attribution.** A pulse can be written
  by anyone and its `adversary` field is free text; one such pulse scored a
  whitelisted, top-ranked documentation domain 90. Now: an indicator OTX
  itself marks benign (`false_positive`, or `validation` lists `whitelist`)
  scores 0; a host on a popularity list (`majestic`, `alexa`, `akamai`,
  `ad_network`) is capped at 10; only OTX's own negative `reputation` is a
  strong signal; pulse counts and named adversaries / malware families top
  out at 50, which stays Low after weighting and cannot corroborate
  another source.
- **URLhaus: scored by what is being served now.** A host record lists
  every URL ever reported there, and any hit used to score 80. Now: a URL
  still online → 95; host on Spamhaus DBL / SURBL → 80; newest report
  within 90 days → 70, within a year → 45, older → 25. For a single URL,
  offline and older than 90 days → 50 (was 70).
- **A URL never scores below its host.** Looking up a URL also enriches and
  caches its host (domain or IP); the host's composite appears as the
  `Host` row and the URL's final score is the higher of the two (result
  field `via_host`). The host's sources are not copied in. The score is
  written to history once. `URL_HOST_FLOOR=0` turns this off. Costs one
  host lookup per distinct host, cached like any other.
  Cached views (`/show`, the dashboard's recent list) rebuild the `Host`
  row from the host's cached rows, without a lookup.
- **Evidence in the detail column** (dashboard, MCP compact output): URLhaus
  host rows read `2 URLs reported · 0 online · newest 2023-09-26`, OTX rows
  say when OTX whitelists the indicator or the host is merely popular, and
  the `Host` row names the host and its tier.

  Effect on a real cache of 38 indicators: 7 change, all downward or to the
  intended tier (the documentation domain 86 Critical → 24 Low; an
  empty-file hash 25 Low → 0). Cached scores change at the next refresh.

## [1.2.0] — 2026-11-13

### Added

- **Autostart: `shadowscope supervise` and `install-windows.ps1 -AutoStart`.**
  `supervise` starts the dashboard, restarts it when it stops (2 s → 60 s
  back-off), logs to `<home>\\logs\\supervisor.log` and runs once per user.
  `-AutoStart` registers it at logon through one per-user `HKCU\\…\\Run`
  value running `pythonw` — no admin rights, no window, no Task Scheduler
  and no PowerShell logon script, which locked-down PCs often block.
  Optional, **off by default**: `-AutoUpdateHours N` /
  `--update-hours N --source <checkout>` fast-forwards a clean git checkout
  and reinstalls; a failed install rolls the checkout back.
- **`install-windows.ps1 -WithMcp`** installs the MCP extra, puts
  `shadowscope-mcp.exe` in `<InstallDir>in` and prints both the
  `claude mcp add` command and a ready-to-paste `~/.claude.json` block for
  machines that only have the Claude desktop app.
- **E-mail addresses are an indicator type.** An address gets a local
  `Email` module (free mailbox provider, disposable-address service, role
  mailbox, `+tag`, look-alike / IDN domain, machine-generated mailbox name)
  and, unless it sits on a free provider, the reputation of its **domain**:
  the domain is enriched and cached as its own indicator and its sources
  are folded into the address's result (`via_domain`). Addresses work in
  the Batch paste box, import, MCP tools and the block/allow lists (an
  address also matches an entry for its domain), and the Related panel
  links addresses and domains both ways.
- **URL structure.** Every URL gets a local `URL` module: host, registered
  domain, port, path, file extension, parameter names, and flags for
  credentials before the host, raw-IP host, executable / macro / archive
  download, punycode, a redirect parameter carrying another URL,
  non-standard port, link shortener, deep sub-domains, login wording, very
  long or encoded paths, plain http. Scores are capped at 70, weight 0.5 —
  structure can raise suspicion, not prove anything. The Related panel
  gains **SAME PATH, OTHER HOST** (the same kit or gate on another site).
- **Page screenshots.** For IPs, domains and URLs with urlscan.io history,
  the Enrich view lists the past scans and shows the screenshot urlscan
  took in its sandbox — on request, one at a time. The image is fetched by
  the local server through `core.http` (rate-limited, counted by the quota
  meter), never by the browser, and cached in `data/screenshots/` (newest
  200). Only scan ids listed in that indicator's own cached answer can be
  requested, so the endpoint is not a general proxy.
  `GET /api/ui/screenshots`, `GET /api/ui/screenshot`.
- **YARAify source (hashes).** abuse.ch YARAify is looked up for every hash
  with the existing `ABUSECH_AUTH_KEY`: which YARA rules and ClamAV
  signatures matched the file, sightings, first/last seen. The answer is
  summarised before caching. Scored by the kind of match (Malpedia family
  rule 90, real ClamAV signature 85, malware-named YARA rule 80, PUA only
  40, generic rules only 20, nothing 0), weight 0.85. A Malpedia family
  rule also yields a `family` that links the file to other indicators of
  that family. Lookup only — no file is ever submitted.
- **Quota meter.** Every request sent through `core.http` is tallied per
  source and UTC day (`api_usage` table): answered, refused with 429,
  failed, or held back by the local rate limiter (never sent). The Sources
  drawer shows today / 7 days / month per source and, where a limit is
  known, how much is left. Assumed free-tier limits ship for VirusTotal,
  AbuseIPDB, IPinfo and Censys; state your own with
  `SHADOWSCOPE_QUOTAS=virustotal=1000/day,shodan=100/month`. Counting can
  be switched off with `SHADOWSCOPE_USAGE=0`. `GET /api/ui/usage`.
- **MCP analyst tools.** `shadowscope-mcp` gains ten tools that work on the
  local database only and never call a provider: `search_cache`,
  `related_indicators`, `ioc_timeline`, `report` (Markdown for an indicator
  or a case), `set_verdict`, `add_note`, `list_cases`, `assign_case`,
  `watchlist` (list / add / remove) and `user_list` (list / add / remove /
  check on the block and allow lists). Re-checking the watchlist stays in
  the dashboard because it spends API quota.
- **Backup and restore.** Cache tab → *backup & restore*. `download backup`
  saves one consistent SQLite file (cached answers, score history, verdicts,
  notes, cases, watchlist, saved filters, block/allow lists — never API
  keys). `restore from file…` first validates the file and shows what it
  holds next to what is here now; confirming replaces the database after
  saving the current one as `ioc.db.pre-restore-<time>.bak` (newest three
  kept). Older-schema backups are migrated. `GET /api/ui/backup`,
  `POST /api/ui/restore` (`dry_run`, `X-Confirm: restore`).
- **Hash a file locally.** `HASH FILE` on the input bar (or drop a file on
  it) computes SHA-256 and SHA-1 inside the browser with WebCrypto and
  enriches the SHA-256. The file itself never leaves the machine — only
  the hash is looked up, exactly as if it had been typed. Up to 1 GB. The
  file name and size can be saved as a note on the hash.
- **Your own blocklist and allowlist.** New LISTS tab (`g l`) and
  `+ BLOCK` / `+ ALLOW` on the Enrich analyst bar. Entries are exact
  indicators, CIDR ranges, or domains (which cover their subdomains), stored
  locally and applied without a restart. A blocklist match adds a
  `Blocklist` source scoring 100 at full weight; an allowlist match skips
  every lookup and scores 0, like the env allowlist (which is unchanged).
  The most specific entry wins; on a tie the blocklist does. Cached
  indicators reflect list changes immediately.
  `GET/POST /api/ui/lists`, `DELETE /api/ui/lists/{id}`.
- **Reports.** One indicator (Enrich view → REPORT) or a whole case (Cases
  tab) as Markdown, or as a clean printable page whose button leads to the
  browser's Save as PDF — no PDF library involved. An indicator report
  holds score, verdict, case, tags, notes, per-source scores, timeline and
  related indicators; a case report a summary table plus a section per
  member. Indicators are always defanged and all source text is escaped.
  `GET /api/ui/report`, `GET /api/ui/cases/{case}/report` (`format=md|html`).
- **Import with details.** The Batch tab's add box gains PREVIEW IMPORT for
  STIX 2.x JSON (indicator patterns, observables, vulnerabilities; names and
  descriptions become notes, labels and whatever an indicator `indicates`
  become tags), CSV with a header (`ioc` / `indicator` / `ip` / `domain` /
  `url` / `hash` …, optional `case`, `tags`, `note`, `verdict`) and plain
  text, up to 2 MB / 2000 indicators. The preview shows what was found;
  then IMPORT ONLY stores everything locally with no lookups, or IMPORT +
  ENRICH also looks up the first 200. Re-importing a file duplicates
  nothing and never overwrites an existing verdict.
  `POST /api/ui/import/preview`, `POST /api/ui/import/apply`.
- **Timeline per indicator.** The Enrich view gains a TIMELINE block: one
  newest-first list mixing what sources reported (registered, first/last
  seen, listed, certificate issued, CVE published, KEV added, upcoming
  expiry) with what happened locally (first enriched, each score change,
  verdicts, notes, case/tag assignments, watchlist). Kinds can be toggled;
  two sources reporting the same fact on the same day are one row.
  `GET /api/ui/timeline` — cache-only.
- **Search tab** (`g f`). One box over everything stored locally:
  indicator values, verdicts, notes, cases, tags, malware families and the
  full text of cached source answers (`deep`, on by default). Words are
  ANDed, `"quoted phrases"` stay together, defanged input is understood, and
  every row says where it matched. Filters: type, minimum score, verdict,
  case, watched, has notes, last seen; sort; CSV export. Searches can be
  saved by name. `GET /api/ui/search`, `GET/POST/DELETE /api/ui/filters` —
  cache-only, no provider calls.
- **Related panel.** The Enrich view's RELATED box now answers "what else
  should I look at?" from the local cache alone (`GET /api/ui/related`, no
  provider calls): same case, same malware family, same network (announced
  prefix, else /24), same registered domain or URLs hosted on the IP, hosts
  seen with it (DNS records, reverse DNS, passive DNS), subdomains from
  certificates, shared tags, same registrar. Indicators already enriched
  show their score and open for free; hosts only named in the data are
  marked NEW and enrich on click.
- **Analyst workflow.** Per indicator: a manual verdict (malicious /
  suspicious / benign / false positive) stored beside the score and never
  altering it, free notes, and a watch switch. **Cases tab**: create, close
  / reopen, rename, describe, export as defanged Markdown; empty cases are
  listed. **Watch tab**: a real watchlist with a per-indicator alert
  threshold and `CHECK NOW` (fresh re-check one at a time; degraded runs are
  shown but never compared); the old list is kept below as HISTORY.
- **Batch tab: paste or drop a list.** `+ ADD INDICATORS` opens a box that
  takes one indicator per line or any text (log, email, report) and a
  dropped/selected file. New `POST /api/ui/extract` pulls the indicators out
  (off the event loop, 256 KB / 200-indicator caps, CVE ids and AS numbers
  included) and the tab enriches them three at a time with a progress bar,
  a STOP button and failed/degraded counts. Degraded rows get a marker.
  `EXPORT .csv` now works (it had no handler) and neutralises formula cells.
- **Wide-screen Enrich layout (>= 1600 px).** The source attribution table
  moves into the hero's right column: spider and map sit side by side with
  the table directly beneath (beside the spider for non-IP types), so the
  verdict evidence is visible without scrolling. Below 1600 px nothing
  changes. Static asset version bumped to `?v=121`.
- **Retry failed sources** button on the degraded banner. A plain re-enrich
  serves sources that answered from the 24 h cache and refetches only the
  unavailable ones, so no quota is spent twice; the MCP `enrich_ioc` docstring
  tells agents the same.

### Fixed

- **MCP server found no API keys when installed** (pip / Windows installer):
  it looked for `.env` beside the package instead of in the per-user home.
  CLI, REST and MCP entry points now load it through one helper
  (`core/envfile.py`).
- **Windows installer reported "Python 3.10+ not found" under Windows
  PowerShell 5.1** although a valid Python was present: 5.1 strips embedded
  double quotes from native-command arguments, which turned the version
  probe into a syntax error. The probe no longer needs quotes, Python 3.14
  is tried, and a failure lists every candidate with the reason. CI now
  runs the installer under 5.1 as well as PowerShell 7.
- **A repeated key in `.env` silently switched a source off** when the last
  occurrence was the template's empty line. The last non-empty value is
  used and the duplicate is reported (key name and line numbers only) on
  stderr, in MCP `list_sources` (`_env_warnings`) and in the dashboard's
  Sources drawer. The template now keeps every key in one block.
- **Rate limits starved small batches.** URLhaus and ThreatFox were
  configured as daily list downloads (4 / hour) although they are per-IOC
  query APIs, and URLscan, IPQS, OTX, Pulsedive, PDNS and MalwareBazaar were
  set well under their free tiers — a 10-IP run marked them unavailable.
- **Dashboard showed things the API did not say.** Degraded results now carry
  a visible banner naming each unavailable source and its reason, the spider
  marks those axes `n/a` instead of "no hit", and the attribution header
  counts answered vs unavailable. The "fetched" column uses the real cache
  timestamp per source (new `modules[*].fetched_at`) instead of a string
  hash. The score-delta chip only appears on an actual change and no longer
  draws an invented 7-day sparkline; the empty history state explains why
  degraded runs are not recorded.
- **Consensus contradicted the score.** Context-only sources (Censys, rDNS,
  PDNS, ASN joined Shodan/IPinfo/crt.sh) left the denominator and a source
  now "flags" at 40+ rather than at any non-zero score.
- **GreyNoise `suspicious`** scored 0; now 50.
- **Diff tab** never rendered (defaulted to two ids that do not exist).
- **Batch tab** listed only the 8-row recent strip; it now lists the cache.
- **Watch tab** timestamps had no date. NVD showed "anonymous" with a key set.

## [1.1.0] — 2026-11-10

### Added

- **Windows installer** — `scripts/install-windows.ps1` / `install-windows.cmd`:
  per-user, no admin. venv + `shadowscope.exe` launcher on the user PATH,
  `.env` created from the template (placeholders blanked, ACL restricted to
  the current user), `-DryRun`, `-Uninstall [-Purge]`. Windows CI job.
- **`SHADOWSCOPE_HOME`** + per-user config/data dir for installed copies
  (`core/paths.py`). Source checkouts and Docker keep `ioc_tool/.env` +
  `ioc_tool/data/`. Migration: a copy previously pip-installed into
  `site-packages` kept its cache in `site-packages/ioc_tool/data/`; move
  `ioc.db` to the new per-user `data/` dir to keep history.

- **MCP server** — `shadowscope-mcp` (`pip install "shadowscope[mcp]"`,
  `ioc_tool/mcp_server.py`) exposes `enrich_ioc`, `enrich_many`,
  `extract_and_enrich`, `show_cached`, `list_sources`, `cache_stats` over
  stdio for Claude Code and other MCP clients. Runs the orchestrator
  in-process against the same `.env` + SQLite cache as the CLI; no REST
  server needed. Register with
  `claude mcp add --scope user shadowscope -- shadowscope-mcp`.

### Changed

- **Scoring calibration.** VirusTotal scores the detection **count**
  (`>=3 → 65`, `>=6 → 85`, `>=20 → 95`, `suspicious` at half weight)
  instead of `malicious / total_engines`, which rendered a 5/94 verdict
  as a 5. EPSS takes `max(probability, percentile_bucket)` — raw EPSS
  probabilities are tiny by construction, so the 90th percentile used to
  score 3. The `Heuristics` composite keeps its strongest sub-signal
  rather than averaging them.
  **These change existing scores**; `final_score` values stored before
  this release are not comparable with new ones.

- **One version string.** `ioc_tool.__version__` (1.1.0) is the single
  source: `pyproject` reads it dynamically, `/` and `/health` return it, and
  `/ui` injects it as `window.SHADOWSCOPE_VERSION` so the dashboard badge no
  longer hard-codes `v0.9.2`.
- **Dependency pins**: `requests` 2.32.5 → 2.33.0 (PYSEC-2026-2275),
  `python-dotenv` 1.2.1 → 1.2.2 (PYSEC-2026-2270) — both surfaced by the new
  `pip-audit` job; `pytest` 9.0.2 → 9.0.3.
- **CI hardening.** `permissions: contents: read`; actions pinned to commit
  SHAs; matrix adds Python 3.13 and 3.14; new `install-smoke` job
  (`pip install ".[mcp]"`, console scripts, version parity) and an advisory
  `pip-audit` job. `.github/dependabot.yml` for pip + GitHub Actions.
- **Tri-state source results.** Timeout, connection error, 429, 5xx, 401/403
  and local rate-limit refusals used to collapse into "no data" — the IOC
  was scored from whatever answered and that score was persisted, so a
  throttled VT free tier produced fake "score dropped" alerts in `watch`.
  `core/http.py` now records a per-task failure ledger, `_run_source`
  returns an `Unavailable` marker instead of `None` for sources that never
  answered (incl. fetcher exceptions), and every result carries
  `degraded: bool` + `unavailable: {source: reason}`. When an opinion
  source is unavailable the composite is returned but **not** written to
  `last_score` / `score_history`; `watch` skips the delta; the CLI prints a
  warning; `/api/ui/*` and the SSE `skipped` frame expose the reason.
  WHOIS "no match" stays a no-hit; other WHOIS exceptions count as failures.
- **Composite score v2 — strongest weighted signal + corroboration** replaces
  the weighted mean (`core/score.py::calculate_final_risk`). v1 let "no data"
  zeros and weak sources drag confirmed hits down: a Tor exit with AbuseIPDB
  100 + Pulsedive 95 scored 57 "Medium", a Feodo-listed C2 14 "Safe". Now
  `final = max(score × weight) (+10 when ≥ 2 sources are ≥ 50 weighted)`,
  clamped 0–100. Results carry `score_version: 2`; `score_history` rows store
  the version so pre-v2 points are not compared with new ones. Tor weight
  0.7 → 0.5 (a lone exit node reads Medium, not High). The cache-derived
  composite used by `/show` and the dashboard recent strip now passes named
  scores, so it applies real weights instead of the 0.5 default.
- **Certificate transparency now goes to api.ctlogs.dev first** (new
  `modules/ctlogs.py`, optional `CTLOGS_API_KEY`), with crt.sh as the
  automatic fallback. ctlogs answers in ~50 ms and does not 502 on large
  zones; its free tier only covers certificates valid now or expired
  within 90 days, so `total` is a 90-day count. Same cache key / display
  name (`crt.sh`); a `provider` field and the dashboard detail string say
  which backend answered. `docker-compose.yml` now also forwards
  `PULSEDIVE_API_KEY`, `CENSYS_API_KEY`, `CTLOGS_API_KEY`.
- `requirements.txt` pins `fastapi==0.162.2` (was 0.118.0). The `mcp` extra
  on Python 3.14 needs `starlette>=0.49`, which FastAPI 0.118 rejects; the
  full suite passes unchanged on 0.162.2.

- **Brutalist React dashboard** at `/ui` — terminal-grade aesthetic
  (orange accent, dense monospace, score-coded ticker, score banner,
  tab nav: Enrich / Batch / Watch / Cases / Diff). React 18 +
  Babel-standalone in-browser. Legacy vanilla UI preserved at
  `/ui-classic`.
- **Live backend wiring** for the brutalist dashboard. New
  `GET /api/ui/enrich` endpoint synthesises the UI-shape fields
  (stable `id`, pre-computed `agreement`, per-module `detail`
  summaries, `prev_score` from `iocs.last_score`) around the raw
  orchestrator output. Frontend `window.shadowscopeFetch()` helper +
  rewired `onEnrich` flow; mock data stays as a fallback when the
  request fails.
- **Pulsedive** enrichment source (free tier; `PULSEDIVE_API_KEY` for
  higher quota). Risk-tier → 0-100 score mapping.
- **Tags + cases** — `shadowscope tag <ioc> --tag X --case Y --note Z`,
  `shadowscope cases`. New `ioc_tags` table with idempotent UNIQUE
  constraint + note upsert on conflict.
- **Watch mode** — `shadowscope watch [--case=X] [--threshold=N]
  [--webhook=URL] [--json]` re-enriches IOCs, diffs vs stored
  `last_score`, emits deltas. Cron-friendly.
- **Source agreement matrix** — `output.consensus_summary()` reports
  flagged-vs-missed across opinion sources. Markdown reports surface
  a one-line consensus tag.
- **PyPI packaging** — `pyproject.toml` ships a buildable wheel via
  `setuptools.build_meta`. Dependencies pinned, `web/static/*` and
  `data/*.json` shipped as package-data, console_scripts entry.

### Fixed

- **Offset-aware WHOIS dates silently dropped two domain signals.**
  `calculate_whois_score` and `heuristics.nrd_check` subtracted an
  offset-aware `creation_date` from a naive `datetime.now()`, raising
  `TypeError`. Raised inside a thread-pooled source, it was swallowed by
  the orchestrator's `gather(return_exceptions=True)`, so the WHOIS row
  vanished — and with it the NRD heuristic, which reads WHOIS's payload.
  Registrars returning offset-aware dates therefore had newly-registered-
  domain detection silently disabled. Naive dates are now assumed UTC.
- Wheel shipped `web/static/index.html` only — `/ui` loaded blank on any
  pip/pipx install. Package-data now globs `web/static/**/*` and includes
  `.env.example`.
- `enrich -f` crashed with `UnicodeDecodeError` on UTF-16 files (Windows
  PowerShell 5.1 `>` default) and kept a stray BOM on UTF-8-with-BOM files.
- Redirected output on Windows (`--csv > out.csv`) could raise
  `UnicodeEncodeError` under cp1252; stdio is forced to UTF-8 there.
- `.env` with a UTF-8 BOM silently dropped its first key.
- **ThreatFox scored substring matches as hits.** `search_ioc` is a substring
  search; the module took `data[0]`, so `google.com` inherited a confidence-75
  `sites.google.com/...` malware URL and scored 80. Only an entry whose IOC
  equals the query (ip:port → host, URL modulo trailing slash) counts now;
  the highest-confidence exact match is returned with a `related_hits`
  count for pivoting.
- **URLhaus, ThreatFox and MalwareBazaar were silently dead.** abuse.ch's
  query APIs have required an `Auth-Key` header since 2024 and answered
  every ShadowScope request with `401`, which the soft-fail contract
  turned into "no data". New `ABUSECH_AUTH_KEY` (one free key from
  auth.abuse.ch covers all three) is sent on every call; without it the
  three sources are skipped and `/sources` reports them as not configured
  instead of always-on.
- **CLI enriched the defanged string.** `enrich 1[.]2[.]3[.]4` classified
  the input correctly but queried every source (and keyed the cache) with
  the literal `1[.]2[.]3[.]4`, so defanged IOCs always came back "Safe".
  `parser.normalize_value` now refangs ip/domain/url/hash/email; `enrich`
  and `show` pass the normalised value. The REST API already did this.
- **IPQS never ran.** The module read `IP_QUALITY_SCORE` while every
  template/doc/compose file and `/sources` said `IPQS_API_KEY`. Documented
  name now wins; the legacy name is still honoured.
- **WHOIS errors corrupted `--json`/`--csv` output** — the module printed
  `WHOIS error: …` to stdout from a worker thread. Now stderr.
- **Four different risk-tier scales.** `show` (≥70 Critical / ≥40 Medium /
  else Low), the `enrich` table (0 Safe / <40 Low / <75 Medium / <100 High /
  100 Critical, Tor forced Critical), `core/output` and `core/llm`
  (80/60/40/20) disagreed, so a score of 65 read as Medium, Low and High
  depending on the surface. One `core.score.risk_tier()` table
  (80/60/40/20, matching `docs/ARCHITECTURE.md` and the dashboard) now
  drives all of them; Tor is shown as a flag instead of re-tiering.

- Suppress Python 3.12+ `DeprecationWarning` from the default SQLite
  `datetime` adapter by registering an explicit ISO 8601 adapter at module
  load time.

## [0.7.0] — 2026-05-15

### Added

- **Allowlist** (`ALLOWLIST_CIDRS`, `ALLOWLIST_DOMAINS`) — short-circuits
  the enrichment pipeline when an IOC matches a corp range or internal
  domain. Saves API quota on bulk enrichment of mixed logs. Domain
  matches are subdomain-aware; CIDR supports IPv4 + IPv6.

## [0.6.0] — 2026-05-15

### Added

- **Heuristics module** (`ioc_tool/core/heuristics.py`) — dependency-free,
  deterministic score amplifiers that run post-gather on already-enriched
  data. Surfaces under a single `Heuristics` pseudo-module entry.
  - **NRD flag** — newly registered domain via WHOIS `creation_date`.
    Four buckets: fresh (<7d, 95) / nrd (<30d, 75) / recent (<90d, 40) /
    mature (0).
  - **DGA detection** — Shannon entropy + uncommon-bigram fraction +
    longest-consonant-run, weighted composite. English domains 5–25, DGA
    samples 80+.
  - **Typosquat / homograph** — confusable-aware Damerau-Levenshtein vs
    `WATCHLIST_DOMAINS` env. Visual substitutions (1↔l, 0↔o, rn↔m) cost
    0 instead of 1. Confusable-only lookalikes score 95; real
    distance-1 typos score 85.
  - **IDN homograph** — decodes `xn--` punycode, flags mixed-script
    labels (Cyrillic 'а' in Latin context) at 90. Pure-script IDNs
    (испытание.com, мир.рф) score 50 (legit but worth flagging).

## [0.4.0-batch-A] — 2026-05-15

### Added

- **abuse.ch Feodo Tracker** (IP, no key) — botnet C2 blocklist
  mirrored to disk via `FEODO_LIST_TTL_HOURS` env.
- **abuse.ch SSL Blacklist** (hash, no key) — SHA-1 malicious cert
  fingerprints; short-circuits non-SHA1 inputs.
- **crt.sh** (domain, no key) — certificate-transparency search with
  subdomain enumeration + most-recent-issuance metadata.

## [0.3.0] — 2026-05-15

### Added

- **STIX 2.1 export** (`--stix`) — hand-rolled bundle with `indicator`
  SDOs. Stable `uuid5(name)` IDs (idempotent re-enrichment). Patterns
  match the OASIS 2.1 spec for IP / domain / URL / hash.
- **Markdown report** (`--md`) — case-doc with score banner, per-source
  table, heuristics bullets, optional LLM verdict block.
- **Bulk parallel** — `enrich_many{,_async}` fans out across IOCs via
  `asyncio.gather`. Wall-clock becomes `max(per-IOC)` instead of sum.
- **Pipe support** — `echo 1.2.3.4 | shadowscope enrich -` routes through
  the text-extractor pipeline.
- **`CACHE_TTL_HOURS` env** — tunable freshness window (float, fallback
  24 h). Replaces hardcoded 24 h staleness in `should_refresh`.
- **`--no-cache` flag** — bypasses the SQLite cache, forces a fresh
  fetch from every source. Propagated via `ContextVar` so per-source
  `asyncio.to_thread` workers see the flag without explicit threading.
- **Tor list staleness** — `TOR_LIST_TTL_HOURS` env (default 24 h);
  refresh on first miss or expiry; stale-on-failure fallback.
- **Punycode decode** — IDN/homograph detection in the heuristics module
  (see 0.6.0).

### Fixed

- Pre-existing bug where the human-mode CLI branch dropped `--no-cache`
  before reaching the orchestrator.

## [0.2.0] — 2026-05-15

### Added

- **`pyproject.toml`** — package metadata + ruff (E/W/F/I/B/UP/SIM) +
  mypy + pytest configuration.
- **Mypy CI step** alongside ruff + pytest on Python 3.10 / 3.11 / 3.12.
- **CI + mypy + ruff badges** in README.
- **`requirements-dev.txt`** — pinned `mypy==2.1.0` + `types-requests`.

### Changed

- Type hints sufficient for mypy clean across 37 source files
  (non-strict baseline, `ignore_missing_imports`, `whois` override).
- Ruff clean across 30 files: bare-except, unused imports/vars, trailing
  whitespace, `zip(..., strict=True)`, ternaries replacing trivial
  if/else, SIM/UP fixes.

## [0.1.0] — 2026-05-14 — Initial v1.0 ship

### Added

- Core enrichment pipeline (`enrich_ioc`, `enrich_ioc_async`) with
  parallel fan-out across 19 sources via `asyncio.to_thread` +
  `asyncio.gather`.
- Sources: VirusTotal, AbuseIPDB, Shodan, IPQualityScore, IPinfo,
  GreyNoise, URLhaus, ThreatFox, MalwareBazaar, OTX, URLscan,
  Hybrid Analysis, Joe Sandbox, FileScan.io, Tor exit list, WHOIS,
  NVD, EPSS, CISA KEV.
- IOC types: IP, domain, URL, hash (MD5/SHA1/SHA256), email, CVE.
- Defang / refang of input + output formats.
- IOC extraction from free-form text (`--text` flag).
- LLM natural-language verdict via local Ollama (`--summary` flag).
- FastAPI REST API + iframe-embeddable dashboard at `/ui`.
- Docker (multi-stage `python:3.12-slim`, non-root) + docker-compose.
- 183 offline tests using `responses` mocking.
