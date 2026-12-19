# ShadowScope 🛰️

[![CI](https://github.com/Raizer1996/Shadow-Scope/actions/workflows/ci.yml/badge.svg)](https://github.com/Raizer1996/Shadow-Scope/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![mypy: checked](https://img.shields.io/badge/mypy-checked-blue.svg)](https://mypy-lang.org/)
[![ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![IOC Types](https://img.shields.io/badge/IOC-IP%20%7C%20Domain%20%7C%20URL%20%7C%20Hash%20%7C%20File-orange.svg)](docs/ARCHITECTURE.md)

**ShadowScope** is a terminal-based IOC (Indicator of Compromise) enrichment and analysis tool. It aggregates data from multiple threat intelligence sources to produce a comprehensive risk assessment for IPs, domains, URLs, file hashes, and files.

<img width="562" height="110" alt="banner" src="https://github.com/user-attachments/assets/d356a536-f94d-4a9a-8c64-eabfbd54381b" />

## 🚀 Features

- **Multi-Source Enrichment**
  - **VirusTotal** — Malicious detection counts and analysis stats
  - **AbuseIPDB** — Confidence scores and usage types (ISP, Data Center)
  - **Shodan** — Host tags (VPN, Proxy), open ports, and vulnerabilities
  - **IPQualityScore** — Fraud and risk scoring
  - **IPinfo** — Organization and ASN details
  - **Tor Detection** — Identifies active Tor exit nodes
  - **WHOIS** — Domain creation dates and registrar info, read over RDAP (HTTPS, from the domain's own registry); WHOIS on port 43 only for TLDs without RDAP
  - **URLhaus** — abuse.ch malicious URL database (free abuse.ch Auth-Key)
  - **ThreatFox (abuse.ch)** — fresh community-shared IOCs (free abuse.ch Auth-Key)
  - **MalwareBazaar (abuse.ch)** — hash → malware family + sample metadata (free abuse.ch Auth-Key)
  - **YARAify (abuse.ch)** — hash → matching YARA rules + ClamAV signatures (same Auth-Key; lookup only)
  - **URL structure / E-mail (local)** — URLs are broken down and flagged without a network call; e-mail addresses are analysed locally and inherit the reputation of their domain
  - **GreyNoise** — classifies internet background noise vs targeted activity (kills SOC false positives)
  - **AlienVault OTX** — community pulse / threat-actor reports (free key)
  - **URLscan.io** — historical scan search, screenshots + verdicts (free key, optional)
  - **CVE triage** — NVD CVSS + EPSS exploit probability + CISA KEV (Known Exploited Vulnerabilities) catalog

  <img width="1341" height="529" alt="enrich result" src="https://github.com/user-attachments/assets/033a128a-68db-4fdd-8698-7d0f09439246" />
  <img width="363" height="422" alt="risk score" src="https://github.com/user-attachments/assets/6d584762-5951-4ebb-98b4-25b9395feb10" />

- **Smart Risk Scoring**
  - Composite risk score (0–100)
  - Color-coded tiers: **Safe**, **Low**, **Medium**, **High**, **Critical**, and **Unknown** when no reputation source has a record of the indicator (not the same as safe)
  - Class labels kept apart from the score: Tor exit, VPN, internet scanner, public DNS resolver, CDN edge, cloud hosting, each with its evidence
  - Automatic flagging of VPNs, proxies, and Tor exit nodes
  - 24 h SQLite cache — no wasted API quota on repeat queries

- **Parallel multi-source enrichment** — every applicable source fires concurrently via `asyncio.to_thread`; ~9× faster than serial for multi-source IP queries (wall-clock becomes `max(per-source latency)` instead of the sum)

- **LLM verdict (optional)** — 2-3 sentence natural-language reasoning via local Ollama. Pass `--summary` on the CLI or `?summary=true` on the API; configurable via `OLLAMA_BASE_URL` / `OLLAMA_MODEL`. Gracefully degrades to no-op when Ollama is unreachable

- **Plain CLI**
  - One subcommand per job; no menu, no start-up banner, no network check before a command runs
  - Rich text formatting with tables and colors

## ⚡ Quick start

```bash
git clone https://github.com/Raizer1996/Shadow-Scope.git
cd Shadow-Scope
pip install -r requirements.txt
cp ioc_tool/.env.example ioc_tool/.env
nano ioc_tool/.env          # paste your API keys
python3 -m ioc_tool.main    # lists the commands
```

## 🪟 Windows install

Per-user, no admin rights. Needs Python 3.10+ ([python.org](https://www.python.org/downloads/windows/) or `winget install Python.Python.3.12`) and Git.

```powershell
git clone https://github.com/Raizer1996/Shadow-Scope.git
cd Shadow-Scope
.\scripts\install-windows.cmd
```

`install-windows.cmd` runs `scripts\install-windows.ps1` with `-ExecutionPolicy Bypass` for that one process only; it does not change your machine's policy. The installer:

- creates a venv in `%LOCALAPPDATA%\ShadowScope\venv`
- puts a `shadowscope.exe` launcher on your **user** PATH
- creates `%LOCALAPPDATA%\ShadowScope\.env` with empty key slots, readable by your account only
- keeps the cache in `%LOCALAPPDATA%\ShadowScope\data\`

Then:

```powershell
notepad $env:LOCALAPPDATA\ShadowScope\.env   # paste API keys
# open a NEW terminal so PATH refreshes
shadowscope enrich 8.8.8.8
shadowscope serve                             # dashboard at http://127.0.0.1:8765/ui
```

| Task | Command |
|------|---------|
| Preview without changing anything | `.\scripts\install-windows.cmd -DryRun` |
| Upgrade | `git pull`, then re-run the installer (`.env` and data are kept) |
| Custom location | `... -InstallDir D:\Tools\ShadowScope` (sets `SHADOWSCOPE_HOME`) |
| Uninstall (keep keys + cache) | `.\scripts\install-windows.cmd -Uninstall` |
| Uninstall everything | `.\scripts\install-windows.cmd -Uninstall -Purge` |

Without cloning: `pipx install git+https://github.com/Raizer1996/Shadow-Scope.git`. The `.env` then goes in `%LOCALAPPDATA%\ShadowScope\.env` (copy `.env.example` from the repo). You can also use the Docker image via Docker Desktop.

Windows notes:

- IOC lists written by PowerShell 5.1 (`> iocs.txt`, which is UTF-16) and by Notepad (UTF-8 with BOM) are read correctly.
- `--csv` / `--json` output redirected to a file is UTF-8.

## 🛠️ Installation (Linux / macOS / from source)

1. **Clone the repository**

   ```bash
   git clone https://github.com/Raizer1996/Shadow-Scope.git
   cd Shadow-Scope
   ```

2. **Install dependencies**

   ```bash
   pip install -r requirements.txt
   ```

3. **Configure API keys**

   ```bash
   cp ioc_tool/.env.example ioc_tool/.env
   nano ioc_tool/.env
   ```

   See [`docs/API_KEYS.md`](docs/API_KEYS.md) for provider signup links and free-tier limits.

   Minimum recommended: `VT_API_KEY` + `ABUSEIPDB_API_KEY`. Missing keys are skipped gracefully.

   Installed with `pip` / `pipx` instead of running from the checkout? Then `.env` and the cache live in a per-user directory: `~/.local/share/shadowscope/` on Linux, `~/Library/Application Support/ShadowScope/` on macOS. Set `SHADOWSCOPE_HOME=/some/dir` to choose a different directory.

## 💻 Usage

ShadowScope uses discoverable argparse subcommands. Run with no arguments to list
them, or pass a subcommand for a one-shot operation.

> Paste defanged IOCs (`1[.]2[.]3[.]4`, `hxxp://evil[.]com`, `user[at]example[.]com`) — they're auto-refanged on input. Use `--defang` to defang results on output so reports are safe to share.

**Run the dashboard at every logon (Windows)**

```powershell
scripts\install-windows.ps1 -AutoStart                 # start at logon, restart if it stops
scripts\install-windows.ps1 -AutoStart -AutoUpdateHours 6   # also keep a git checkout up to date
```

One per-user registry value (`HKCU\...\Run\ShadowScope`) runs `pythonw -m ioc_tool.main supervise`: no admin
rights, no console window, no Task Scheduler. Log: `<InstallDir>\logs\supervisor.log`. Auto-update is off unless
asked for; it only fast-forwards a clean checkout and rolls back if the reinstall fails. While Claude has the MCP
server open Windows keeps `shadowscope-mcp.exe` locked, so that update waits until Claude is closed.
On other systems run `shadowscope supervise` from your own service manager.

**MCP server (Claude Code / any MCP client)**

```bash
pip install "shadowscope[mcp]"
claude mcp add --scope user shadowscope -- shadowscope-mcp
```

On Windows the installer does both parts: `scripts\install-windows.ps1 -WithMcp` installs the extra, puts
`shadowscope-mcp.exe` in `<InstallDir>\bin` and prints the registration command.

No `claude` CLI (Claude desktop app only)? Add the server by hand to `~/.claude.json`
(`%USERPROFILE%\.claude.json`) and restart Claude — use the full path to the launcher:

```json
{
  "mcpServers": {
    "shadowscope": {
      "command": "C:\\Users\\<you>\\AppData\\Local\\ShadowScope\\bin\\shadowscope-mcp.exe",
      "args": []
    }
  }
}
```

The MCP server reads the **same** `.env` and cache as the CLI and the dashboard (`ioc_tool/.env` in a checkout,
the per-user home when installed, `SHADOWSCOPE_HOME` overrides). If `list_sources` shows keyed sources as not
configured, check that file — a repeated key is reported in `_env_warnings`.

Exposes `enrich_ioc`, `enrich_many`, `extract_and_enrich`, `show_cached`, `list_sources`, `cache_stats`, `triage` (ranks the indicators of a pasted text from local data only) plus the local-only analyst tools `search_cache`, `related_indicators`, `ioc_timeline`, `report`, `record` (verdict, note and case in one call), `list_cases`, `watchlist`, `user_list`, `delete_ioc` over stdio, running the same pipeline and cache as the CLI (no REST server required).

**Enrich a single IOC** (IP / domain / URL / hash / CVE)

```bash
python3 -m ioc_tool.main enrich 8.8.8.8
python3 -m ioc_tool.main enrich CVE-2024-1234
```

**LLM verdict** (optional — requires a local [Ollama](https://ollama.com) install)

```bash
python3 -m ioc_tool.main enrich 8.8.8.8 --summary
```

Appends a 2-3 sentence natural-language verdict below the table. Override the model or endpoint via `OLLAMA_MODEL` / `OLLAMA_BASE_URL`. If Ollama is unreachable the call returns silently and the rest of the report still prints.

**Bulk enrich from a file** (one IOC per line)

```bash
python3 -m ioc_tool.main enrich -f iocs.txt
```

**Extract IOCs from text**

Paste a ticket, email body, or threat report and ShadowScope will pull every
IP, domain, URL, hash, email, CVE id and AS number out (refanging on the way
in) and enrich each one.

Some things are recognised and deliberately **not** looked up; they are
listed with the reason instead of being dropped silently:

- internal addresses and names (`10.x`, `192.168.x`, CGNAT, `*.local`,
  `*.corp`, `*.lan`) — these never leave the machine, typed in directly or
  found in text;
- version numbers that look like an address (`v7.12.3.4`);
- an MD5 or SHA-1 next to the SHA-256 of the same file (one lookup per file).

```bash
python3 -m ioc_tool.main enrich --text "Saw 1.2.3.4 hit our firewall and email from attacker@evil.com"
echo "blob with hxxp://evil[.]com/bad" | python3 -m ioc_tool.main enrich -
cat ticket.txt | python3 -m ioc_tool.main enrich -
```

**Machine-readable output** for SIEM / spreadsheet pipelines

```bash
python3 -m ioc_tool.main enrich 8.8.8.8 --json
python3 -m ioc_tool.main enrich -f iocs.txt --csv > report.csv
```

`--json` emits the full result payload; `--csv` flattens to the key columns (IOC, type, final score, risk tier, per-source highlights). Both keep stdout parse-clean — banners and warnings are routed to stderr.

**Large batches and rate limits**

```bash
python3 -m ioc_tool.main enrich -f iocs.txt --wait
```

VirusTotal's free tier allows 4 lookups a minute. A batch spends them on hashes and URLs first, then IPs, then bare domains; whatever does not fit comes back marked `rate_limited` (run again later: answered sources are cached, only the missing ones are fetched). `--wait` queues for them instead and finishes complete, at about a minute per four VirusTotal lookups.

Scarce sources are asked only when it can change the answer: VirusTotal is skipped when the free sources already put an indicator in Critical, and Censys (monthly quota) is asked only for an IP that scores Medium or higher. The result lists what was left out (`held`, "Not asked" in the table and the dashboard). `--deep` asks everything for one run; `SPEND_POLICY=full` does so always.

```bash
python3 -m ioc_tool.main enrich 8.8.8.8 --deep
```

**Shodan-only host lookup**

```bash
python3 -m ioc_tool.main shodan 1.1.1.1
```

**Show cached enrichment** for a previously-enriched IOC

```bash
python3 -m ioc_tool.main show 8.8.8.8
```

**Ask only some sources** — refresh one answer without spending the rest

```bash
python3 -m ioc_tool.main enrich 44d88612fea8a8f36de82e1278abb02f --only virustotal
python3 -m ioc_tool.main enrich suspicious.example --only otx,urlscan --no-cache
```

Only the named sources are contacted. Every other source shows its last stored answer, and the score covers all of it.

**Triage** — which of the indicators in this log matter? Local data only, nothing is sent

```bash
python3 -m ioc_tool.main triage firewall.log            # top ten, ranked: block / watch / ignore / unknown
cat alert.txt | python3 -m ioc_tool.main triage - --top 0 --json
python3 -m ioc_tool.main triage firewall.log --live     # second step: look the shown ones up (spends quota)
```

Every indicator is counted, internal addresses are skipped, and the rest is checked against your block/allow lists, the downloaded lists (Feodo, SSLBL, Tor exits, CISA KEV), the offline feeds below and the cache. `unknown` means no local data has seen it, not that it is clean; the summary line names local data that is missing or old.

**Offline feeds** — keep the URLhaus and ThreatFox dumps on this machine

```bash
python3 -m ioc_tool.main feeds update     # feeds need ABUSECH_AUTH_KEY; also refreshes Feodo, SSLBL, Tor, KEV
python3 -m ioc_tool.main feeds status
```

The copies take about 150 MB in the data folder. With a copy present, a URLhaus or ThreatFox lookup still gets an answer when the query API is rate-limited, down or has no key. The dashboard server and the MCP server refresh the copies once a day (`SHADOWSCOPE_FEEDS=manual` or `off` to stop that). The download address contains your Auth-Key, so ShadowScope never prints, logs or stores it.

**Help at any level**

```bash
python3 -m ioc_tool.main --help
python3 -m ioc_tool.main enrich --help
```

## 🌐 REST API

`shadowscope serve` launches a FastAPI server that exposes the enrichment pipeline over HTTP — built for integration with the homelab secops dashboard or any other consumer that wants JSON instead of CLI.

```bash
pip install -r requirements.txt
export SHADOWSCOPE_API_TOKEN=$(openssl rand -hex 32)  # optional — omit for unauthed localhost-only use
shadowscope serve --host 0.0.0.0 --port 8765
curl -H "Authorization: Bearer $SHADOWSCOPE_API_TOKEN" "http://localhost:8765/enrich?ioc=8.8.8.8"
```

The CLI entry name is `shadowscope` when installed; from a checkout use `python3 -m ioc_tool.main serve ...`. Both forms work identically.

**Endpoints**

| Method | Path | Purpose |
|--------|------|---------|
| GET    | `/` | Service info |
| GET    | `/health` | Liveness — always public |
| GET    | `/enrich?ioc=<value>` | Enrich one IOC (auto-detected, refanged) |
| POST   | `/enrich/bulk` | `{"iocs": [...]}` — concurrent enrichment |
| POST   | `/extract` | `{"text": "..."}` — extract IOCs from a blob and enrich each |
| GET    | `/show?ioc=<value>` | Cached enrichment, no refetch — 404 if not cached |
| GET    | `/sources` | `{source_name: key_present}` — never returns key values |

Add `?defang=true` to any enrichment endpoint to defang the returned `ioc` field. Add `?summary=true` to `/enrich`, `/enrich/bulk`, or `/extract` to attach an LLM-generated `llm_summary` field via local Ollama (omitted when Ollama is unreachable). Auth (`SHADOWSCOPE_API_TOKEN`) and CORS (`SHADOWSCOPE_CORS_ORIGINS`, comma-separated, default `*`) are env-configurable. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#rest-api) for the full breakdown.

**Web dashboard** — once the server is up, open `http://localhost:8765/ui` for a minimal terminal-themed UI: paste one IOC, a comma/newline list, or a full text blob and the page picks the right call (`/enrich`, `/enrich/bulk`, or `/extract`) automatically. An indicator's page opens with the verdict, one line of context and the evidence table; analyst tools, the radar, the map and history are collapsed sections. `http://localhost:8765/ui#ioc=<indicator>` opens a stored indicator directly (from the local cache only; a link never starts a lookup). The Indicators tab is one table of everything stored locally: search it, filter it, see what changed, paste a list or import a STIX / CSV file. The page works offline: its libraries and font ship with the app, and opening it contacts no other host (the map's street tiles from OpenStreetMap are off until you switch them on). It is iframe-embeddable into the homelab secops dashboard via `?token=<bearer>` in the URL. See the **Dashboard** section in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#dashboard) for the embed pattern.

<!-- TODO: dashboard screenshot -->

## 🐳 Docker

ShadowScope ships with a multi-stage `Dockerfile` and a single-service `docker-compose.yml` so it can be dropped straight into a homelab compose stack as another containerised service.

```bash
cp .env.example .env       # fill in your API keys + (optional) bearer token
docker compose up -d
curl http://localhost:8765/health
```

Then open the dashboard at `http://localhost:8765/ui`.

The image runs as a non-root `shadowscope` user, exposes `8765`, and uses the FastAPI `/health` route for its container healthcheck. The compose stack mounts a named `shadowscope-data` volume at `/app/ioc_tool/data` to persist the SQLite cache and CISA KEV snapshot across restarts. On Linux Docker the container reaches the host's Ollama at `host.docker.internal:11434` via the `host-gateway` extra_host. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#container-deployment) for the full breakdown.

## 📚 Documentation

| Doc | Purpose |
|-----|---------|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Module map, data flow, scoring algorithm |
| [`docs/API_KEYS.md`](docs/API_KEYS.md) | Provider signup, free-tier limits, env vars |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | Open backlog and planned features |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | How to contribute, PR rules, conventions |
| [`CLAUDE.md`](CLAUDE.md) | AI / contributor orientation guide |

## 🗺️ Roadmap

Highlights (full list in [`docs/ROADMAP.md`](docs/ROADMAP.md)):

- Argparse subcommands (`shadowscope enrich <ioc>`)
- JSON / CSV output for SIEM ingest
- Bulk mode (`-f iocs.txt`)
- Plugin loader — drop-in modules with no `enrich.py` edits
- PyPI package + Docker image

## 🤝 Contributing

PRs welcome. See [`CONTRIBUTING.md`](CONTRIBUTING.md).

## 🛡️ License

[MIT](LICENSE). For educational and defensive use. Use responsibly.
