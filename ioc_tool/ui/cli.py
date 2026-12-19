import argparse
import json
import os
import sys
from datetime import datetime
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

from ..core import (
    database,
    enrich,
    extractor,
    feeds,
    parser,
    paths,
    triage,
)
from ..core import (
    defang as defang_mod,
)
from ..core import (
    llm as llm_mod,
)
from ..core import (
    output as output_mod,
)
from ..core import (
    score as score_mod,
)
from ..modules import (
    abuseipdb,  # noqa: F401  (imported for side-effect parity with previous CLI)
    shodan_mod,
    vt,  # noqa: F401
)

console = Console()
# Separate console pinned to stderr — used when stdout must stay parse-clean
# (e.g. `--json` / `--csv` output piping into SIEMs and spreadsheets).
err_console = Console(stderr=True)


# Reasons the text extractor gives for leaving a value out, in plain words.
_IGNORED_LABELS = {
    "internal_address": "internal address",
    "internal_name": "internal name",
    "version_string": "version number, not an address",
    "same_file": "weaker hash of a file already listed",
}


def _display_ioc(value: str, should_defang: bool) -> str:
    """Return the IOC string in the form expected by the user.

    When ``--defang`` is active we route the value through
    :func:`ioc_tool.core.defang.defang` so the rendered report is safe to
    paste into mail/ticket systems. Otherwise the live value is returned
    unchanged.
    """
    if should_defang and isinstance(value, str):
        return defang_mod.defang(value)
    return value


# ---------------------------------------------------------------------------
# Configuration / formatting helpers
# ---------------------------------------------------------------------------


def check_config(quiet: bool = False) -> None:
    """Print a warning panel for missing API keys.

    When ``quiet`` is True, the panel is routed to stderr so that
    callers piping ``--json`` / ``--csv`` to stdout still get a
    parse-clean machine-readable payload.
    """
    missing: list[str] = []
    if not os.getenv('VT_API_KEY'):
        missing.append("VT_API_KEY (VirusTotal)")
    if not os.getenv('ABUSEIPDB_API_KEY'):
        missing.append("ABUSEIPDB_API_KEY (AbuseIPDB)")
    if not os.getenv('SHODAN_API_KEY'):
        missing.append("SHODAN_API_KEY (Shodan)")

    if missing:
        target = err_console if quiet else console
        target.print(
            Panel(
                f"[yellow]Warning: Missing API Keys for: {', '.join(missing)}.\n"
                f"Some modules will be skipped. Configure {paths.env_file()} to enable them.[/yellow]",
                title="Configuration Warning",
                expand=False,
            )
        )


# One colour per tier — tiers come from core.score.risk_tier so the CLI
# never disagrees with --json / the dashboard about what a score means.
_TIER_COLORS = {
    "Unknown": "grey62",
    "Safe": "green",
    "Low": "blue",
    "Medium": "orange1",
    "High": "red",
    "Critical": "purple",
}


def get_score_color(score: int) -> str:
    return _TIER_COLORS[score_mod.risk_tier(score)]


def _format_pdns_details(pdns_data: dict[str, Any]) -> str:
    """Render the Passive DNS block for the per-IOC detailed view.

    Shape::

        first 2024-03-14  last 2026-05-15  (794 d, 12 records)
        rrnames: example.com, other.example.com, ...

    Returns an empty string when the payload is empty so the CLI cell
    just shows the score column without spurious whitespace.
    """
    if not pdns_data:
        return ""
    first = pdns_data.get('first_seen') or ''
    last = pdns_data.get('last_seen') or ''
    # Surface YYYY-MM-DD only — the full timestamp is in the JSON dump.
    if first:
        first = first[:10]
    if last:
        last = last[:10]
    age = pdns_data.get('age_days')
    records = pdns_data.get('record_count') or 0
    rrnames = pdns_data.get('top_rrnames') or []

    parts: list[str] = []
    if first:
        parts.append(f"first {first}")
    if last:
        parts.append(f"last {last}")
    tail_bits: list[str] = []
    if isinstance(age, int):
        tail_bits.append(f"{age} d")
    if records:
        tail_bits.append(f"{records} records")
    if tail_bits:
        parts.append("(" + ", ".join(tail_bits) + ")")
    line = "  ".join(parts)
    if rrnames:
        names = ", ".join(rrnames[:5])
        line += f"\nrrnames: {names}"
    return line


def print_single_result(result: dict[str, Any], should_defang: bool = False) -> None:
    """Used for 'show' command - detailed view of a single IOC."""
    ioc_value = _display_ioc(result['ioc'], should_defang)
    ioc_type = result['type']
    final_score = result['final_score']
    risk_level = score_mod.result_tier(result)
    color = _TIER_COLORS[risk_level]

    console.print(
        Panel(
            f"[bold {color}]IOC: {ioc_value} ({ioc_type.upper()})[/bold {color}]",
            expand=False,
        )
    )

    table = Table(title="Module Results")
    table.add_column("Source", style="cyan")
    table.add_column("Score", justify="right")
    table.add_column("Details", style="dim")

    for source, data in result['modules'].items():
        score_val = data['score']
        score_color = get_score_color(score_val)

        details = ""
        if source == 'Virustotal':
            stats = data['data'].get('last_analysis_stats', {})
            details = f"Malicious: {stats.get('malicious', 0)}/{sum(stats.values())}"
        elif source == 'AbuseIPDB':
            details = f"Confidence: {data['data'].get('abuseConfidenceScore')}%"
        elif source == 'WHOIS':
            creation = data['data'].get('creation_date')
            details = f"Created: {creation}"
        elif source == 'TOR':
            details = "Tor Exit Node Detected"
        elif source == 'URLhaus':
            urlhaus_data = data['data']
            threat = urlhaus_data.get('threat', 'unknown')
            tags = urlhaus_data.get('tags') or []
            tag_str = f" [{', '.join(str(t) for t in tags)}]" if tags else ""
            details = f"Threat: {threat}{tag_str}"
        elif source == 'GreyNoise':
            gn_data = data['data']
            classification = gn_data.get('classification', 'unknown')
            name = gn_data.get('name')
            details = (
                f"Class: {classification}"
                + (f" — {name}" if name else "")
            )
        elif source == 'ThreatFox':
            tf_data = data['data']
            threat_type = tf_data.get('threat_type', 'unknown')
            malware = tf_data.get('malware', '')
            confidence = tf_data.get('confidence_level')
            parts = [f"Threat: {threat_type}"]
            if malware:
                parts.append(f"Malware: {malware}")
            if confidence is not None:
                parts.append(f"Confidence: {confidence}")
            details = " — ".join(parts)
        elif source == 'OTX':
            otx_data = data['data'] or {}
            pulse_info = otx_data.get('pulse_info') or {}
            pulse_count = pulse_info.get('count', 0) or 0
            pulses = pulse_info.get('pulses') or []
            parts = [f"Pulses: {pulse_count}"]
            # First few pulse names, truncated for readability.
            for pulse in pulses[:3]:
                name = (pulse.get('name') or '').strip()
                if not name:
                    continue
                if len(name) > 60:
                    name = name[:57] + '...'
                parts.append(name)
            adversary = ''
            if pulses:
                adversary = (pulses[0].get('adversary') or '').strip()
            if adversary:
                parts.append(f"Adversary: {adversary}")
            details = " — ".join(parts)
        elif source == 'URLscan':
            us_data = data['data'] or {}
            try:
                total = int(us_data.get('total', 0) or 0)
            except (TypeError, ValueError):
                total = 0
            us_results = us_data.get('results') or []
            parts = [f"Scans: {total}"]
            # First few result links (analysts click through for screenshots).
            for entry in us_results[:3]:
                if not isinstance(entry, dict):
                    continue
                link = entry.get('result')
                if link:
                    parts.append(f"[dim]{link}[/dim]")
            # If any malicious verdict, surface tags from the first one.
            for entry in us_results:
                if not isinstance(entry, dict):
                    continue
                verdicts = entry.get('verdicts') or {}
                overall = verdicts.get('overall') or {}
                if overall.get('malicious') is True:
                    tags = overall.get('tags') or []
                    if tags:
                        parts.append(
                            "Tags: " + ", ".join(str(t) for t in tags[:3])
                        )
                    break
            details = " — ".join(parts)
        elif source == 'NVD':
            nvd_data = data['data'] or {}
            metrics = nvd_data.get('metrics') or {}
            cvss_v31 = metrics.get('cvssMetricV31') or []
            base_score = None
            severity = None
            vector = None
            if cvss_v31:
                cvss_data = (cvss_v31[0] or {}).get('cvssData') or {}
                base_score = cvss_data.get('baseScore')
                severity = cvss_data.get('baseSeverity')
                vector = cvss_data.get('vectorString')
            descriptions = nvd_data.get('descriptions') or []
            description = ''
            for d in descriptions:
                if isinstance(d, dict) and d.get('lang') == 'en':
                    description = (d.get('value') or '').strip()
                    break
            parts = []
            if base_score is not None:
                parts.append(f"CVSS: {base_score}")
            if severity:
                parts.append(f"Severity: {severity}")
            if vector:
                parts.append(f"Vector: {vector}")
            if description:
                short = description if len(description) <= 120 else description[:117] + '...'
                parts.append(short)
            details = " — ".join(parts) if parts else "No CVSSv3.1 metric"
        elif source == 'EPSS':
            epss_data = data['data'] or {}
            try:
                epss_val = float(epss_data.get('epss', 0) or 0)
            except (TypeError, ValueError):
                epss_val = 0.0
            try:
                pct = float(epss_data.get('percentile', 0) or 0)
            except (TypeError, ValueError):
                pct = 0.0
            details = (
                f"EPSS: {epss_val:.5f} — Percentile: {pct * 100:.3f}%"
            )
        elif source == 'KEV':
            kev_data = data['data'] or {}
            vendor = kev_data.get('vendorProject', '')
            product = kev_data.get('product', '')
            date_added = kev_data.get('dateAdded', '')
            due_date = kev_data.get('dueDate', '')
            ransomware = kev_data.get('knownRansomwareCampaignUse', '')
            parts = ["Known-Exploited"]
            if vendor or product:
                parts.append(f"{vendor} {product}".strip())
            if date_added:
                parts.append(f"Added: {date_added}")
            if due_date:
                parts.append(f"Due: {due_date}")
            if ransomware == 'Known':
                parts.append("[red](ransomware)[/red]")
            details = " — ".join(parts)
        elif source == 'MalwareBazaar':
            mb_data = data['data']
            signature = mb_data.get('signature') or 'unknown'
            file_type = mb_data.get('file_type', '')
            file_size = mb_data.get('file_size', '')
            first_seen = mb_data.get('first_seen', '')
            parts = [f"Signature: {signature}"]
            if file_type:
                parts.append(f"Type: {file_type}")
            if file_size:
                parts.append(f"Size: {file_size}")
            if first_seen:
                parts.append(f"First seen: {first_seen}")
            details = " — ".join(parts)
        elif source == 'PDNS':
            details = _format_pdns_details(data.get('data') or {})

        table.add_row(source, f"[{score_color}]{score_val}[/{score_color}]", str(details))

    console.print(table)
    console.print(
        f"\n[bold]Final Risk Score: [{color}]{final_score} ({risk_level})[/{color}][/bold]"
    )
    if risk_level == score_mod.UNKNOWN_TIER:
        console.print("[dim]No reputation source has a record of it: not the same as safe.[/dim]")
    classes = [c for c in (result.get('classes') or []) if isinstance(c, dict) and c.get('label')]
    if classes:
        console.print("[bold]Class:[/bold] " + " · ".join(str(c['label']) for c in classes))
        for c in classes:
            console.print(f"[dim]  {c['label']}: {c.get('evidence', '')}[/dim]")
    console.print("-" * 40)


def print_aggregated_table(
    results: list[dict[str, Any]],
    should_defang: bool = False,
) -> None:
    """Used for 'enrich' command - summary table of all IOCs."""
    sorted_results = sorted(results, key=lambda x: (x['type'], -x['final_score']))

    table = Table(title="ShadowScope Results", box=None, show_lines=False)
    table.add_column("Type", style="bold magenta", width=8)
    table.add_column("IOC", style="white")
    table.add_column("Summary", style="dim")

    malicious_iocs: list[str] = []

    for res in sorted_results:
        score = res['final_score']
        ioc_type = res['type'].upper()
        ioc_value = _display_ioc(res['ioc'], should_defang)
        modules = res.get('modules', {})

        summary_parts: list[str] = []

        # VirusTotal Summary
        if 'VirusTotal' in modules:
            vt_data = modules['VirusTotal']['data']
            stats = vt_data.get('last_analysis_stats', {})
            malicious = stats.get('malicious', 0)
            if malicious > 0:
                summary_parts.append(f"[red]VT:Y[/red] [red]Score:{malicious}[/red]")
            else:
                summary_parts.append("[green]VT:N[/green]")

        # AbuseIPDB Summary
        if 'AbuseIPDB' in modules:
            abuse_data = modules['AbuseIPDB']['data']
            conf = abuse_data.get('abuseConfidenceScore', 0)
            if conf > 0:
                summary_parts.append(f"Abuse:{conf}")

        # Shodan / Tor (VPN/Proxy)
        is_vpn = False
        is_proxy = False
        is_tor = False

        if 'TOR' in modules:
            is_tor = True
            summary_parts.append("[purple]Tor:True 🧅[/purple]")

        if 'Shodan' in modules:
            shodan_data = modules['Shodan']['data']
            tags = shodan_data.get('tags', [])
            if 'vpn' in tags:
                is_vpn = True
            if 'proxy' in tags:
                is_proxy = True

        # AbuseIPDB also has usageType
        if 'AbuseIPDB' in modules:
            usage = modules['AbuseIPDB']['data'].get('usageType', '')
            if usage and 'VPN' in usage:
                is_vpn = True
            if usage and 'Proxy' in usage:
                is_proxy = True

        if is_vpn:
            summary_parts.append("[yellow]VPN:True[/yellow]")
        if is_proxy:
            summary_parts.append("[yellow]Proxy:True[/yellow]")

        # URLhaus (abuse.ch)
        if 'URLhaus' in modules:
            urlhaus_score = modules['URLhaus']['score']
            if urlhaus_score > 0:
                urlhaus_data = modules['URLhaus']['data']
                tags = urlhaus_data.get('tags') or []
                tag_fragment = (
                    " " + ",".join(str(t) for t in tags[:2]) if tags else ""
                )
                summary_parts.append(f"[red]URLhaus:HIT[/red]{tag_fragment}")

        # ThreatFox (abuse.ch) — fresh community-shared IOCs
        if 'ThreatFox' in modules:
            tf_score = modules['ThreatFox']['score']
            if tf_score > 0:
                tf_data = modules['ThreatFox']['data']
                malware = tf_data.get('malware')
                malware_fragment = f" [dim]({malware})[/dim]" if malware else ""
                summary_parts.append(f"[red]TF:HIT[/red]{malware_fragment}")

        # MalwareBazaar (abuse.ch) — hash → sample lookup
        if 'MalwareBazaar' in modules:
            mb_score = modules['MalwareBazaar']['score']
            if mb_score > 0:
                mb_data = modules['MalwareBazaar']['data']
                signature = mb_data.get('signature')
                sig_fragment = f" [dim]({signature})[/dim]" if signature else ""
                summary_parts.append(f"[red]MB:HIT[/red]{sig_fragment}")

        # AlienVault OTX — community pulse / threat-actor reports
        if 'OTX' in modules:
            otx_data = modules['OTX']['data'] or {}
            pulse_info = otx_data.get('pulse_info') or {}
            pulse_count = pulse_info.get('count', 0) or 0
            try:
                pulse_count = int(pulse_count)
            except (TypeError, ValueError):
                pulse_count = 0
            if pulse_count >= 1:
                if pulse_count >= 10:
                    color = 'red'
                elif pulse_count >= 3:
                    color = 'orange1'
                else:
                    color = 'yellow'
                pulses = pulse_info.get('pulses') or []
                adversary = ''
                if pulses:
                    adversary = (pulses[0].get('adversary') or '').strip()
                adversary_fragment = f" [dim]({adversary})[/dim]" if adversary else ""
                summary_parts.append(
                    f"[{color}]OTX:{pulse_count} pulses[/{color}]{adversary_fragment}"
                )

        # URLscan.io — historical scan-archive search
        if 'URLscan' in modules:
            us_data = modules['URLscan']['data'] or {}
            try:
                us_total = int(us_data.get('total', 0) or 0)
            except (TypeError, ValueError):
                us_total = 0
            if us_total >= 1:
                us_results = us_data.get('results') or []
                malicious_entry = None
                for entry in us_results:
                    if not isinstance(entry, dict):
                        continue
                    verdicts = entry.get('verdicts') or {}
                    overall = verdicts.get('overall') or {}
                    if overall.get('malicious') is True:
                        malicious_entry = entry
                        break
                if malicious_entry:
                    tags = (
                        ((malicious_entry.get('verdicts') or {}).get('overall') or {}).get('tags')
                        or []
                    )
                    tag_fragment = f" [dim]({tags[0]})[/dim]" if tags else ""
                    summary_parts.append(
                        f"[red]URLscan:Malicious[/red]{tag_fragment}"
                    )
                else:
                    summary_parts.append(
                        f"[yellow]URLscan:{us_total} seen[/yellow]"
                    )

        # NVD — CVSS base score colored by severity tier
        if 'NVD' in modules:
            nvd_data = modules['NVD']['data'] or {}
            metrics = nvd_data.get('metrics') or {}
            cvss_v31 = metrics.get('cvssMetricV31') or []
            if cvss_v31:
                cvss_data = (cvss_v31[0] or {}).get('cvssData') or {}
                base_score = cvss_data.get('baseScore')
                severity = cvss_data.get('baseSeverity') or ''
                if isinstance(base_score, (int, float)):
                    if base_score >= 9.0:
                        nvd_color = 'red'
                    elif base_score >= 7.0:
                        nvd_color = 'orange1'
                    elif base_score >= 4.0:
                        nvd_color = 'yellow'
                    else:
                        nvd_color = 'green'
                    sev_fragment = f" [{nvd_color}]{severity}[/{nvd_color}]" if severity else ""
                    summary_parts.append(
                        f"[{nvd_color}]CVSS:{base_score}[/{nvd_color}]{sev_fragment}"
                    )

        # EPSS — exploit-probability percentile
        if 'EPSS' in modules:
            epss_data = modules['EPSS']['data'] or {}
            try:
                pct = float(epss_data.get('percentile', 0) or 0)
            except (TypeError, ValueError):
                pct = 0.0
            pct_display = pct * 100
            if pct >= 0.99:
                summary_parts.append("[red]EPSS:99%+[/red]")
            elif pct >= 0.90:
                summary_parts.append(f"[orange1]EPSS:{pct_display:.1f}%[/orange1]")
            else:
                summary_parts.append(f"[dim]EPSS:{pct_display:.1f}%[/dim]")

        # CISA KEV — Known Exploited Vulnerabilities catalog hit
        if 'KEV' in modules:
            kev_data = modules['KEV']['data'] or {}
            vendor = kev_data.get('vendorProject', '')
            product = kev_data.get('product', '')
            label = f"{vendor} {product}".strip() or "listed"
            ransom_fragment = ""
            if kev_data.get('knownRansomwareCampaignUse') == 'Known':
                ransom_fragment = " [red](ransomware)[/red]"
            summary_parts.append(f"[red]KEV: {label}[/red]{ransom_fragment}")

        # GreyNoise — internet background-noise classification
        if 'GreyNoise' in modules:
            gn_data = modules['GreyNoise']['data']
            classification = gn_data.get('classification')
            is_noise = bool(gn_data.get('noise'))
            is_riot = bool(gn_data.get('riot'))
            if classification == 'benign' and is_noise:
                summary_parts.append("[green]GN:Noise/Benign[/green]")
            elif classification == 'benign' and is_riot:
                summary_parts.append("[green]GN:RIOT[/green]")
            elif classification == 'malicious':
                summary_parts.append("[red]GN:Malicious[/red]")
            # classification == 'unknown' -> deliberately omitted to
            # avoid polluting the table with non-signal cells.

        # IPQualityScore
        if 'IPQS' in modules:
            ipqs_score = modules['IPQS']['score']
            if ipqs_score > 75:
                summary_parts.append(f"[red]IPQS:{ipqs_score}[/red]")
            elif ipqs_score > 0:
                summary_parts.append(f"IPQS:{ipqs_score}")

        # IPinfo
        if 'IPinfo' in modules:
            org = modules['IPinfo']['data'].get('org', '')
            if org:
                summary_parts.append(f"[dim]{org}[/dim]")

        # rDNS — PTR hostname for the IP, if resolved
        rdns_mod = modules.get('rDNS')
        if rdns_mod:
            ptr = (rdns_mod.get('data') or {}).get('ptr')
            if ptr:
                summary_parts.append(f"[dim]ptr={ptr}[/dim]")

        # PDNS — first-seen / age in days for the IP, if observed
        pdns_mod = modules.get('PDNS')
        if pdns_mod:
            pd_data = pdns_mod.get('data') or {}
            age = pd_data.get('age_days')
            first = (pd_data.get('first_seen') or '')[:10]
            if first and isinstance(age, int):
                summary_parts.append(f"[dim]pdns={first} ({age}d)[/dim]")

        # Tier label + colour from the shared table (core.score.risk_tier),
        # so this column matches `show`, --json/--csv/--stix/--md and the
        # dashboard. Tor is surfaced as a flag, not by re-tiering: the Tor
        # source already contributes a weighted 100 to the composite.
        risk_level = score_mod.result_tier(res)
        risk_color = _TIER_COLORS[risk_level]
        if is_tor:
            summary_parts.append("[purple]TOR[/purple]")

        summary_parts.append(f"Risk:[{risk_color}]{risk_level}[/{risk_color}]")

        summary_str = "  ".join(summary_parts)

        # STRICT BLOCKING: If VT malicious > 0 OR Risk Score >= 40
        is_malicious = False

        if 'VirusTotal' in modules:
            vt_mal = (
                modules['VirusTotal']['data'].get('last_analysis_stats', {}).get('malicious', 0)
            )
            if vt_mal > 0:
                is_malicious = True

        if score >= 40:
            is_malicious = True

        style = None
        if is_malicious:
            malicious_iocs.append(ioc_value)

        table.add_row(ioc_type, ioc_value, summary_str, style=style)

    console.print(table)

    if malicious_iocs:
        console.print("\n[bold red]🚨 Malicious IOCs (Block List)[/bold red]")
        console.print(Panel("\n".join(malicious_iocs), border_style="red"))
    else:
        console.print("\n[bold green]No malicious IOCs detected.[/bold green]")


# ---------------------------------------------------------------------------
# Subcommand handlers
# ---------------------------------------------------------------------------


def handle_enrich(args: argparse.Namespace) -> None:
    """Enrich one IOC (positional) and/or a newline-delimited file (-f).

    When ``--json`` or ``--csv`` is set, stdout is reserved for the
    machine-readable payload and all decorative chatter (status
    spinners, warnings, "skipping unknown IOC" notes) is routed to
    stderr — pipelines can pipe stdout straight into a SIEM or
    spreadsheet without scrubbing.
    """
    want_json = getattr(args, 'json', False)
    want_csv = getattr(args, 'csv', False)
    want_stix = getattr(args, 'stix', False)
    want_md = getattr(args, 'md', False)
    no_cache = bool(getattr(args, 'no_cache', False))
    wait = enrich.DEFAULT_WAIT_S if getattr(args, 'wait', False) else None
    # Passed on only when asked for, so the plain call is unchanged.
    wait_opt: dict[str, Any] = {'wait': wait} if wait else {}
    if getattr(args, 'deep', False):
        wait_opt['deep'] = True
    deep_opt: dict[str, Any] = {'deep': True} if getattr(args, 'deep', False) else {}
    only_raw = getattr(args, 'only', None)
    if only_raw:
        only_names, only_unknown = enrich.resolve_only(only_raw)
        if only_unknown or not only_names:
            err_console.print(
                f"[red]--only: no such source: {', '.join(only_unknown) or '(none given)'}[/red]\n"
                f"[dim]Sources: {', '.join(enrich.SOURCE_NAMES)}[/dim]"
            )
            sys.exit(2)
        wait_opt['only'] = only_names
        deep_opt['only'] = only_names
    machine_readable = want_json or want_csv or want_stix or want_md
    msg_console = err_console if machine_readable else console

    iocs_to_process: list[str] = []

    # --- Bulk text-blob mode ------------------------------------------------
    # `--text BLOB` and the `-` stdin sentinel both feed into the same
    # extractor pipeline and override any positional / -f input.
    blob_text: str | None = getattr(args, 'text', None)
    if blob_text is None and getattr(args, 'ioc', None) == '-':
        blob_text = sys.stdin.read()

    if blob_text is not None:
        extraction = extractor.extract(blob_text)
        extracted = extraction.iocs
        for bucket in extracted.values():
            iocs_to_process.extend(bucket)
        # One-line summary to stderr so analysts see what was pulled — but
        # only in human mode; JSON/CSV consumers want stdout pristine.
        if not machine_readable:
            total = len(iocs_to_process)
            parts = [f"{len(v)} {k}" for k, v in extracted.items()]
            summary = (
                f"Extracted {total} IOCs: {', '.join(parts)}"
                if parts
                else "Extracted 0 IOCs"
            )
            err_console.print(f"[dim]{summary}[/dim]")
            # Say what was recognised and left out, so nothing looks lost.
            if extraction.ignored:
                by_reason: dict[str, list[str]] = {}
                for item in extraction.ignored:
                    by_reason.setdefault(item["reason"], []).append(item["value"])
                for why, values in by_reason.items():
                    shown = ", ".join(values[:5]) + (" ..." if len(values) > 5 else "")
                    err_console.print(
                        f"[dim]Not looked up ({_IGNORED_LABELS.get(why, why)}): {shown}[/dim]"
                    )
    else:
        if getattr(args, 'ioc', None):
            iocs_to_process.append(args.ioc)

        file_path = getattr(args, 'file', None)
        if file_path:
            try:
                for line in _read_text_lines(file_path):
                    line = line.strip()
                    if line:
                        iocs_to_process.append(line)
            except FileNotFoundError:
                msg_console.print(f"[red]Error: File {file_path} not found.[/red]")
                return
            except OSError as exc:
                msg_console.print(f"[red]Error reading {file_path}: {exc}[/red]")
                return

    # Deduplicate while preserving order — text extraction can produce
    # repeats across types (e.g. domain + email-domain overlap), and the
    # enrichment cache is keyed on value anyway.
    seen: set[str] = set()
    deduped: list[str] = []
    for ioc in iocs_to_process:
        if ioc not in seen:
            seen.add(ioc)
            deduped.append(ioc)
    iocs_to_process = deduped

    if not iocs_to_process:
        msg_console.print("[yellow]No IOCs provided. Pass an IOC positional or -f FILE.[/yellow]")
        return

    # Classify and filter once so both branches share the same view.
    typed_iocs: list[tuple[str, str]] = []
    for ioc in iocs_to_process:
        ioc_type = parser.detect_type(ioc)
        if ioc_type == 'unknown':
            msg_console.print(f"[yellow]Skipping unknown IOC type: {ioc}[/yellow]")
            continue
        # detect_type refangs for classification only; normalise here so the
        # value we enrich, cache and print is the live form (1[.]2[.]3[.]4 →
        # 1.2.3.4). Without this every source was queried for the defanged
        # literal and the IOC came back "Safe".
        typed_iocs.append((parser.normalize_value(ioc, ioc_type), ioc_type))

    results: list[dict[str, Any]] = []
    if typed_iocs:
        if len(typed_iocs) == 1:
            # Single-IOC path stays sync-wrapped so the spinner cleans up.
            value, ioc_type = typed_iocs[0]
            if machine_readable:
                results = [enrich.enrich_ioc(value, ioc_type, no_cache=no_cache, **wait_opt)]
            else:
                label = "Enriching IOC (waiting for rate-limited sources)..." if wait else "Enriching IOC..."
                with console.status(f"[bold green]{label}[/bold green]"):
                    results = [enrich.enrich_ioc(value, ioc_type, no_cache=no_cache, **wait_opt)]
        else:
            # Bulk path — enrich_many starts the batch in spend order
            # (hashes and URLs first) and returns it in input order.
            total = len(typed_iocs)
            if machine_readable:
                results = enrich.enrich_many(typed_iocs, no_cache=no_cache, **wait_opt)
            elif wait:
                # Wait mode is slow on purpose (about a minute per four
                # VirusTotal lookups): show how far it has got.
                with console.status(
                    f"[bold green]Enriching {total} IOCs, waiting for rate-limited sources: 0/{total} done[/bold green]"
                ) as status:
                    def _progress(done: int, of: int, _result: dict | None) -> None:
                        status.update(
                            f"[bold green]Enriching {of} IOCs, waiting for rate-limited sources: "
                            f"{done}/{of} done[/bold green]"
                        )
                    results = enrich.enrich_many(
                        typed_iocs, no_cache=no_cache, wait=wait, on_progress=_progress, **deep_opt,
                    )
            else:
                with console.status(
                    f"[bold green]Enriching {total} IOCs in parallel...[/bold green]"
                ):
                    results = enrich.enrich_many(typed_iocs, no_cache=no_cache, **deep_opt)

    if not results:
        return

    # --- Optional outbound webhook (resolved at handler time) ------------
    # The argparse default is intentionally ``None`` so the env var is read
    # here, NOT at module import. This matters for tests / wrapping scripts
    # that mutate ``SHADOWSCOPE_WEBHOOK_URL`` after the CLI module was
    # imported — the old "default=os.getenv(...)" snapshot lost those
    # late-binding changes silently.
    webhook_url = getattr(args, 'webhook', None) or os.getenv(
        'SHADOWSCOPE_WEBHOOK_URL'
    ) or None

    want_summary = bool(getattr(args, 'summary', False))
    summaries: dict[int, str | None] = {}
    if want_summary:
        # Compute one verdict per result upfront so JSON/CSV and table
        # branches share the same data. Each call wraps its own errors
        # and returns None on failure — never blocks the pipeline.
        for idx, res in enumerate(results):
            summaries[idx] = llm_mod.summarize(res)

    # ----- Emit stdout / table FIRST --------------------------------------
    # Order matters: a webhook receiver under back-pressure must NOT delay
    # the JSON / CSV / STIX payload that downstream pipelines are waiting
    # for. We render the user-visible output here, then fan out webhook
    # POSTs in parallel after the local pipeline has been satisfied.
    if want_json:
        if want_summary:
            payload: list[dict[str, Any]] = []
            for idx, res in enumerate(results):
                merged = dict(res)
                merged['llm_summary'] = summaries.get(idx)
                payload.append(merged)
            print(output_mod.to_json(payload))
        else:
            print(output_mod.to_json(results))
    elif want_csv:
        # Use sys.stdout.write to preserve the trailing newline structure
        # exactly as csv.writer emits it; print() would append an extra \n.
        csv_text = output_mod.to_csv(results)
        if want_summary:
            # Append an llm_summary column on the fly. We pad header +
            # each row so the column count stays balanced.
            lines = csv_text.split("\n")
            if lines and lines[-1] == "":
                trailing_blank = True
                lines = lines[:-1]
            else:
                trailing_blank = False
            if lines:
                lines[0] = lines[0] + ",llm_summary"
                import csv as _csv
                import io as _io
                for i in range(1, len(lines)):
                    summary = summaries.get(i - 1) or ""
                    buf = _io.StringIO()
                    writer = _csv.writer(buf, lineterminator="")
                    writer.writerow([summary])
                    lines[i] = lines[i] + "," + buf.getvalue()
            csv_text = "\n".join(lines) + ("\n" if trailing_blank else "")
        sys.stdout.write(csv_text)
    elif want_stix:
        print(output_mod.to_stix(results))
    elif want_md:
        print(output_mod.to_markdown(results, include_summaries=summaries if want_summary else None))
    else:
        print_aggregated_table(results, should_defang=getattr(args, 'defang', False))
        for res in results:
            if res.get('degraded'):
                missing = ', '.join(f"{k} ({v})" for k, v in (res.get('unavailable') or {}).items())
                console.print(
                    f"[yellow]⚠ {res.get('ioc')}: degraded — no answer from {missing}. "
                    "Score uses the remaining sources; history not updated.[/yellow]"
                )
        if not wait and any(
            reason == 'rate_limited'
            for res in results for reason in (res.get('unavailable') or {}).values()
        ):
            console.print(
                "[dim]Some sources were rate-limited. Run again to fetch only what is missing "
                "(the rest is cached), or add --wait to queue for them.[/dim]"
            )
        only_named = next((res.get('only') for res in results if res.get('only')), None)
        if only_named:
            msg_console.print(
                f"[dim]Asked only: {', '.join(only_named)}. Every other source shows its last stored "
                "answer (or nothing when it was never asked); the score covers all of it.[/dim]"
            )
        held_note = _held_note(results)
        if held_note:
            console.print(f"[dim]{held_note}[/dim]")
        if want_summary:
            for idx, res in enumerate(results):
                verdict = summaries.get(idx)
                if verdict:
                    console.print(
                        Panel(
                            verdict,
                            title=f"LLM Verdict — {res.get('ioc')}",
                            border_style="cyan",
                            expand=False,
                        )
                    )
                else:
                    console.print(
                        f"[dim]LLM summary unavailable for {res.get('ioc')} "
                        "(Ollama not reachable)[/dim]"
                    )

    # Flush stdout so downstream readers see the payload BEFORE we begin
    # the webhook fan-out; otherwise a slow receiver under back-pressure
    # can hold the parent process while the OS buffer still has bytes.
    sys.stdout.flush()

    # ----- Webhook fan-out (after stdout) ---------------------------------
    if webhook_url and results:
        _dispatch_webhooks(
            webhook_url,
            results,
            concurrency=_resolve_webhook_concurrency(args, len(results)),
        )


def _resolve_webhook_concurrency(args: argparse.Namespace, n_results: int) -> int:
    """Clamp ``--webhook-concurrent`` into [1, min(32, n_results)].

    Default is 8. A user may pass ``1`` for serial behaviour (debugging,
    ordering-sensitive receivers, or test isolation). Values outside
    1-32 are clamped to keep memory predictable — the underlying
    rate-limiter is the true governor anyway.
    """
    raw = getattr(args, 'webhook_concurrent', None) or 8
    try:
        n = int(raw)
    except (TypeError, ValueError):
        n = 8
    n = max(1, min(32, n))
    # Cap at the number of results — no point spinning idle workers.
    return min(n, max(1, n_results))


def _dispatch_webhooks(
    webhook_url: str,
    results: list[dict[str, Any]],
    *,
    concurrency: int,
) -> None:
    """POST every result to ``webhook_url`` in parallel; emit a summary line.

    Soft-fail semantics: an individual POST failure (network error,
    non-2xx, rate-limiter starvation) NEVER aborts the loop, never
    affects the CLI exit code, and never mutates stdout (only stderr).
    The 10/s ``webhook`` token bucket in ``core/ratelimit`` is shared
    across workers, so the only effect of raising concurrency is that
    bursts up to the bucket capacity drain in a single tick instead of
    queuing serially behind ``acquire()``.

    Output order on stdout is already locked in (the caller emitted the
    payload before us); POST order is intentionally parallel.
    """
    from concurrent.futures import ThreadPoolExecutor

    from ..core import http as _http

    def _post_one(res: dict[str, Any]) -> tuple[bool, str | None]:
        try:
            ok = _http.post_webhook(webhook_url, res)
        except Exception:
            # post_webhook already swallows exceptions, but belt-and-
            # braces: a future SDK swap shouldn't leak into the worker.
            ok = False
        return ok, res.get('ioc') if isinstance(res, dict) else None

    posted = 0
    failed = 0
    if concurrency <= 1:
        # Serial path — preserves call order (a stable property analysts
        # sometimes lean on when staring at receiver logs) and skips the
        # executor setup cost for one-IOC enrichments.
        for res in results:
            ok, ioc_value = _post_one(res)
            if ok:
                posted += 1
            else:
                failed += 1
                err_console.print(
                    f"[yellow]webhook post failed for {ioc_value}[/yellow]"
                )
    else:
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            futures = {pool.submit(_post_one, res): res for res in results}
            for fut in futures:
                try:
                    ok, ioc_value = fut.result()
                except Exception:
                    ok, ioc_value = False, None
                if ok:
                    posted += 1
                else:
                    failed += 1
                    err_console.print(
                        f"[yellow]webhook post failed for {ioc_value}[/yellow]"
                    )

    # One summary line so a bulk run with 1k IOCs doesn't drown stderr.
    err_console.print(
        f"[dim]webhook: {posted} posted, {failed} failed[/dim]"
    )


def handle_show(args: argparse.Namespace) -> None:
    """Pull cached enrichment for an IOC and print the detailed single-IOC view."""
    ioc_type = parser.detect_type(args.ioc)
    ioc_value = parser.normalize_value(args.ioc, ioc_type)  # refang: cache keys are live-form
    ioc_id = database.get_ioc_id(ioc_value)
    if not ioc_id:
        console.print(f"[red]IOC {ioc_value} not found in database.[/red]")
        return

    result = enrich.enrich_ioc(ioc_value, ioc_type)
    print_single_result(result, should_defang=getattr(args, 'defang', False))

    if getattr(args, 'summary', False):
        verdict = llm_mod.summarize(result)
        if verdict:
            console.print(
                Panel(
                    verdict,
                    title=f"LLM Verdict — {result.get('ioc')}",
                    border_style="cyan",
                    expand=False,
                )
            )
        else:
            console.print(
                "[dim]LLM summary unavailable (Ollama not reachable)[/dim]"
            )


_TRIAGE_STYLE = {"block": "bold red", "watch": "yellow", "ignore": "green", "unknown": "dim"}


def _read_text(path: str) -> str:
    """A text file, or stdin for ``-``; UTF-16 / BOM aware like ``_read_text_lines``."""
    if path == "-":
        return sys.stdin.read()
    return "\n".join(_read_text_lines(path))


def handle_triage(args: argparse.Namespace) -> None:
    """Rank the indicators of a text from local data; ``--live`` is the explicit second step.

    Without ``--live`` nothing leaves this machine: no lookup, no download,
    no database write.
    """
    try:
        text = _read_text(args.file)
    except OSError as exc:
        err_console.print(f"[red]Cannot read {args.file}: {exc.strerror or exc}[/red]")
        sys.exit(2)
    result = triage.triage(text)
    results = result["results"]
    top = args.top if args.top and args.top > 0 else len(results)
    looked_up = 0
    if args.live:
        wanted = [e for e in results[:top] if not e["allowlisted"]]
        if wanted:
            if not args.json:
                err_console.print(f"Looking up {len(wanted)} indicator(s) at the providers…")
            live = enrich.enrich_many([(e["ioc"], e["type"]) for e in wanted])
            by_value = {str(r.get("ioc")).lower(): r for r in live if isinstance(r, dict)}
            asked = {id(e) for e in wanted}
            fresh = []
            for entry in results:
                answer = by_value.get(entry["ioc"].lower()) if id(entry) in asked else None
                fresh.append(triage.apply_live(entry, answer) if answer else entry)
            looked_up = sum(1 for e in fresh if e.get("live"))
            results = triage.rank(fresh)
            result["results"] = results
            result["counts"] = {a: sum(1 for e in results if e["action"] == a) for a in triage.ACTIONS}
            result["summary"] = triage.summarise(result)
    shown = [dict(e) for e in results[:top]]
    if args.defang:
        for entry in shown:
            entry["ioc"] = defang_mod.defang(entry["ioc"])
            entry["why"] = defang_mod.defang(entry["why"])
    if args.json:
        print(json.dumps({
            "total": result["total"],
            "shown": len(shown),
            "live_lookups": looked_up,
            "counts": result["counts"],
            "skipped": result["skipped"],
            "local_data": result["local_data"],
            "summary": result["summary"],
            "results": shown,
        }, indent=2))
        return
    if not results:
        console.print("No indicators found." if not result["total"] else result["summary"])
        return
    t = Table(title=f"Triage: top {len(shown)} of {len(results)}")
    t.add_column("#", justify="right")
    t.add_column("Indicator", overflow="fold")
    t.add_column("Type")
    t.add_column("Seen", justify="right")
    t.add_column("Score", justify="right")
    t.add_column("Tier")
    t.add_column("Do")
    t.add_column("Why", overflow="fold")
    for i, entry in enumerate(shown, 1):
        style = _TRIAGE_STYLE.get(entry["action"], "")
        t.add_row(
            str(i), entry["ioc"], entry["type"], f"x{entry['seen']}", str(entry["score"]), entry["tier"],
            f"[{style}]{entry['action']}[/{style}]" if style else entry["action"],
            entry["why"] or "no local data",
        )
    console.print(t)
    console.print(result["summary"], markup=False)
    if not args.live and result["counts"]["unknown"]:
        console.print("Add --live to look the shown indicators up at the providers (spends API quota).", markup=False)


def _feeds_status_table() -> Table:
    t = Table(title="Offline feeds")
    t.add_column("Feed")
    t.add_column("File")
    t.add_column("Rows", justify="right")
    t.add_column("Downloaded (UTC)")
    t.add_column("Age (h)", justify="right")
    t.add_column("State")
    for row in feeds.status():
        if not row["present"]:
            state = "[yellow]not downloaded[/yellow]"
        elif row["fresh"]:
            state = "[green]fresh[/green]"
        else:
            state = "[yellow]stale[/yellow]"
        t.add_row(
            row["name"],
            row["file"],
            str(row["rows"]) if row["present"] else "—",
            str(row["fetched_at"] or "—").replace("T", " ").replace("+00:00", ""),
            str(row["age_hours"]) if row["age_hours"] is not None else "—",
            state,
        )
    for row in feeds.lists_status():
        if not row["present"]:
            state = "[yellow]not downloaded[/yellow]"
        elif row["fresh"]:
            state = "[green]fresh[/green]"
        else:
            state = "[yellow]stale[/yellow]"
        t.add_row(row["name"], row["file"], "—", "—",
                  str(row["age_hours"]) if row["age_hours"] is not None else "—", state)
    return t


def handle_feeds(args: argparse.Namespace) -> None:
    """Offline feeds: ``status`` (default) and ``update``.

    Nothing here prints the download address or the Auth-Key: a failed
    update shows a short reason only.
    """
    from ..modules import _abusech

    action = getattr(args, 'feeds_action', None) or 'status'
    as_json = bool(getattr(args, 'json', False))
    if action == 'update':
        names = list(getattr(args, 'feed', None) or feeds.FEEDS)
        unknown = [name for name in names if name not in feeds.FEEDS]
        if unknown:
            err_console.print(f"[red]No such feed: {', '.join(unknown)}. Feeds: {', '.join(feeds.FEEDS)}[/red]")
            sys.exit(2)
        force = bool(getattr(args, 'force', False))
        results = [feeds.update(name, force=force) for name in names]
        # With no feed named, the small keyless lists (Feodo, SSLBL, Tor, KEV) too.
        lists = feeds.update_lists(force=force) if not getattr(args, 'feed', None) else []
        if as_json:
            print(json.dumps({
                "results": results, "lists": lists, "feeds": feeds.status(), "lists_state": feeds.lists_status(),
            }, indent=2))
        else:
            failed_lists = [row["list"] for row in lists if not row["ok"]]
            if failed_lists:
                err_console.print(f"[red]Lists not updated: {', '.join(failed_lists)}[/red]")
            for res in results:
                name = feeds.FEEDS[res["feed"]].name
                if res.get("skipped"):
                    console.print(f"{name}: still fresh, not downloaded again ({res['rows']} rows). Use --force to refetch.")
                elif res["ok"]:
                    console.print(f"[green]{name}: updated, {res['rows']} rows[/green]")
                else:
                    err_console.print(f"[red]{name}: not updated: {res.get('reason')}[/red]")
            console.print(_feeds_status_table())
        if any(not res["ok"] for res in [*results, *lists]):
            sys.exit(1)
        return
    if as_json:
        print(json.dumps({
            "mode": feeds.mode(),
            "auth_key_set": _abusech.configured(),
            "feeds": feeds.status(),
            "lists": feeds.lists_status(),
        }, indent=2))
        return
    console.print(_feeds_status_table())
    mode = feeds.mode()
    if mode == "off":
        console.print("Feeds are switched off (SHADOWSCOPE_FEEDS=off): lookups do not read them.")
    elif not _abusech.configured():
        console.print(f"No {_abusech.ENV_VAR} set: the feeds cannot be downloaded.")
    elif mode == "manual":
        console.print("Updated only by `shadowscope feeds update` (SHADOWSCOPE_FEEDS=manual).")
    else:
        console.print("Kept fresh in the background while the dashboard or the MCP server runs; "
                      "`shadowscope feeds update` fetches them now.")


def handle_cases(args: argparse.Namespace) -> None:
    """List all cases, or list IOCs in a single case via ``--case <name>``."""
    database.init_db()

    if args.case:
        rows = database.list_iocs_for_case(args.case)
        if not rows:
            console.print(f"[dim]No IOCs found in case '{args.case}'[/dim]")
            return
        from rich.table import Table
        t = Table(title=f"IOCs in case '{args.case}'")
        t.add_column("IOC")
        t.add_column("Type")
        t.add_column("First seen")
        t.add_column("Last seen")
        for row in rows:
            t.add_row(
                row.get('value') or '',
                row.get('type') or '',
                str(row.get('first_seen') or ''),
                str(row.get('last_seen') or ''),
            )
        console.print(t)
        return

    rows = database.list_cases()
    if not rows:
        console.print("[dim]No cases recorded yet.[/dim]")
        return
    from rich.table import Table
    t = Table(title="Cases")
    t.add_column("Case")
    t.add_column("IOCs", justify="right")
    for row in rows:
        t.add_row(row.get('case_name') or '', str(row.get('ioc_count') or 0))
    console.print(t)


_SPARK_CHARS = " ▁▂▃▄▅▆▇█"


def _sparkline(values: list[int]) -> str:
    """ASCII sparkline of a 0-100 series. Empty input → empty string.

    Each value maps to one of 9 Unicode block characters, picked by which
    8th of the 0-100 range the value lands in. Stable bucketing — same
    series always renders the same way.
    """
    if not values:
        return ""
    out = []
    for v in values:
        idx = max(0, min(8, int(round(v / 100 * 8))))
        out.append(_SPARK_CHARS[idx])
    return "".join(out)


def handle_history(args: argparse.Namespace) -> None:
    """Show every cached enrichment for an IOC + per-source score sparklines.

    Layout:
      - header banner with IOC + type
      - one row per source: source | latest score | sparkline | last seen
      - bottom row: composite trend across all sources combined chronologically
    """
    database.init_db()
    ioc_id = database.get_ioc_id(args.ioc)
    if ioc_id is None:
        console.print(f"[yellow]IOC {args.ioc} not in cache. Run `shadowscope enrich {args.ioc}` first.[/yellow]")
        return

    rows = database.get_all_enrichments(ioc_id)
    if args.source:
        rows = [r for r in rows if r.get('source', '').lower() == args.source.lower()]
    if not rows:
        console.print(f"[dim]No enrichment history for {args.ioc}[/dim]")
        return

    # Group by source, preserving chronological order within each.
    by_source: dict[str, list[dict]] = {}
    for row in rows:
        by_source.setdefault(row['source'], []).append(row)

    from rich.table import Table
    t = Table(title=f"Enrichment history — {args.ioc}")
    t.add_column("Source")
    t.add_column("Latest", justify="right")
    t.add_column("Samples", justify="right")
    t.add_column("Sparkline")
    t.add_column("First seen")
    t.add_column("Last seen")
    for source, entries in sorted(by_source.items()):
        scores = [int(e.get('score') or 0) for e in entries]
        t.add_row(
            source,
            str(scores[-1]) if scores else "",
            str(len(entries)),
            _sparkline(scores),
            str(entries[0].get('timestamp') or ''),
            str(entries[-1].get('timestamp') or ''),
        )
    console.print(t)


def handle_diff(args: argparse.Namespace) -> None:
    """Side-by-side comparison of two IOCs' module scores.

    Shows every source that has data for either IOC; rows where both have
    a score get a delta column. Useful for asking "are these two IOCs
    behaving similarly?" — overlap on URLhaus + ThreatFox + Pulsedive
    suggests shared infrastructure.
    """
    database.init_db()
    id_a = database.get_ioc_id(args.ioc_a)
    id_b = database.get_ioc_id(args.ioc_b)
    if id_a is None:
        console.print(f"[yellow]{args.ioc_a} not in cache — run enrich first[/yellow]")
        return
    if id_b is None:
        console.print(f"[yellow]{args.ioc_b} not in cache — run enrich first[/yellow]")
        return

    def _latest_by_source(ioc_id: int) -> dict[str, int]:
        out: dict[str, int] = {}
        for row in database.get_all_enrichments(ioc_id):
            out[row['source']] = int(row.get('score') or 0)
        return out

    a = _latest_by_source(id_a)
    b = _latest_by_source(id_b)
    sources = sorted(set(a) | set(b))
    if not sources:
        console.print("[dim]Neither IOC has cached enrichments yet.[/dim]")
        return

    from rich.table import Table
    t = Table(title=f"Diff: {args.ioc_a}  vs  {args.ioc_b}")
    t.add_column("Source")
    t.add_column(args.ioc_a, justify="right")
    t.add_column(args.ioc_b, justify="right")
    t.add_column("Δ", justify="right")
    for source in sources:
        sa = a.get(source)
        sb = b.get(source)
        if sa is None and sb is None:
            continue
        sa_str = "" if sa is None else str(sa)
        sb_str = "" if sb is None else str(sb)
        if sa is not None and sb is not None:
            delta = sb - sa
            sign = "+" if delta > 0 else ""
            delta_str = f"{sign}{delta}"
        else:
            delta_str = "—"
        t.add_row(source, sa_str, sb_str, delta_str)
    console.print(t)


def _parse_duration_days(spec: str) -> float:
    """Parse retention specs like ``30``, ``30d``, ``12h`` → fractional days.

    Used by the ``cache prune --older-than`` flag. We accept a bare integer
    (treated as days) for ergonomic CLI use, and a numeric value with a
    one-letter suffix for explicit units. Anything else raises ValueError.
    """
    s = str(spec).strip().lower()
    if not s:
        raise ValueError("empty duration")
    if s[-1] in {"d", "h", "m"}:
        unit = s[-1]
        value = float(s[:-1])
    else:
        unit = "d"
        value = float(s)
    if value <= 0:
        raise ValueError("duration must be positive")
    if unit == "d":
        return value
    if unit == "h":
        return value / 24.0
    return value / 1440.0  # minutes


def handle_cache(args: argparse.Namespace) -> None:
    """Inspect, prune, or wipe the enrichment cache.

    Subcommands (selected via ``args.cache_action``):

    * ``stats``  — print row counts, on-disk size, oldest/newest timestamps,
      and per-source row breakdown for the active workspace.
    * ``prune``  — delete rows older than ``--older-than`` (default: the
      ``RETENTION_DAYS`` env, fall-back 90 days), then optionally cap
      remaining history per (ioc, source) via ``--keep-last``.
    * ``clear``  — explicit wipe by ``--source`` / ``--ioc`` / ``--all``.
      Refuses to run without a filter to prevent accidental ``DELETE FROM``.

    Destructive ops (``prune`` / ``clear``) require ``--yes`` to skip
    confirmation; otherwise they prompt before touching the DB.
    """
    action = getattr(args, 'cache_action', None)
    if action == 'stats':
        stats = database.cache_stats()
        oldest = stats['oldest_timestamp'] or '—'
        newest = stats['newest_timestamp'] or '—'
        size_kb = max(1, stats['db_size_bytes'] // 1024)
        t = Table(title="ShadowScope cache")
        t.add_column("Metric")
        t.add_column("Value")
        t.add_row("DB path", stats['db_path'])
        t.add_row("Size (KB)", str(size_kb))
        t.add_row("IOCs", str(stats['ioc_count']))
        t.add_row("Enrichment rows", str(stats['enrichment_count']))
        t.add_row("Oldest row", str(oldest))
        t.add_row("Newest row", str(newest))
        console.print(t)
        if stats['per_source']:
            ps = Table(title="Rows per source")
            ps.add_column("Source")
            ps.add_column("Rows", justify="right")
            for row in stats['per_source']:
                ps.add_row(row['source'], str(row['rows']))
            console.print(ps)
        return

    if action == 'prune':
        # Resolve the retention window: explicit flag wins over env, which
        # wins over the 90-day fallback.
        if getattr(args, 'older_than', None):
            try:
                days = _parse_duration_days(args.older_than)
            except ValueError:
                console.print(f"[red]Bad --older-than value: {args.older_than}[/red]")
                sys.exit(2)
        else:
            try:
                days = float(os.getenv("RETENTION_DAYS", "90"))
            except ValueError:
                days = 90.0
        keep_n = int(args.keep_last) if getattr(args, 'keep_last', None) else 0

        if not getattr(args, 'yes', False):
            actions = [f"rows older than {days:g} day(s)"]
            if keep_n:
                actions.append(f"keep newest {keep_n} per (ioc, source)")
            console.print(
                f"[yellow]About to prune: {', then '.join(actions)}[/yellow]"
            )
            confirm = Prompt.ask("Proceed?", choices=["y", "n"], default="n")
            if confirm != "y":
                console.print("[dim]Aborted — no rows deleted.[/dim]")
                return

        n_age = database.prune_enrichments_older_than(days)
        n_cap = database.prune_enrichments_keep_last_n(keep_n) if keep_n else 0
        # Record so the auto-prune hook can skip until tomorrow.
        database.set_meta("last_prune", datetime.now().isoformat())
        console.print(
            f"[green]Pruned[/green] {n_age} row(s) older than {days:g}d"
            + (f", {n_cap} row(s) over keep-last={keep_n}" if keep_n else "")
        )
        return

    if action == 'clear':
        # Validate filter combination at the CLI layer so we can produce a
        # friendly error rather than the bare ValueError the DB raises.
        filters = [
            ('source', getattr(args, 'source', None)),
            ('ioc', getattr(args, 'ioc', None)),
            ('all', getattr(args, 'all', False)),
        ]
        active = [name for name, val in filters if val]
        if len(active) != 1:
            console.print(
                "[red]cache clear: pass exactly one of --source, --ioc, --all[/red]"
            )
            sys.exit(2)

        scope_desc = (
            "ALL enrichment rows" if args.all else
            f"every row for IOC '{args.ioc}'" if active[0] == 'ioc' else
            f"every row from source '{args.source}'"
        )
        if not getattr(args, 'yes', False):
            console.print(f"[red]About to delete {scope_desc}[/red]")
            confirm = Prompt.ask("Proceed?", choices=["y", "n"], default="n")
            if confirm != "y":
                console.print("[dim]Aborted — no rows deleted.[/dim]")
                return

        removed = database.clear_enrichments(
            source=args.source if active[0] == 'source' else None,
            ioc_value=args.ioc if active[0] == 'ioc' else None,
            all=bool(args.all) if active[0] == 'all' else False,
        )
        console.print(f"[green]Cleared[/green] {removed} row(s)")
        return

    if action == 'delete':
        raw = defang_mod.refang(str(args.ioc or "").strip())
        ioc_type = parser.detect_type(raw)
        value = parser.normalize_value(raw, ioc_type) if ioc_type != 'unknown' else raw
        ioc_id = database.get_ioc_id(value)
        if ioc_id is None:
            err_console.print(f"[yellow]Not stored: {value}[/yellow]")
            sys.exit(1)
        holds = database.ioc_footprint(int(ioc_id))
        detail = ", ".join(f"{n} {label}" for label, n in holds.items() if n) or "no other rows"
        if not getattr(args, 'yes', False):
            console.print(f"[red]About to delete {value} and everything stored about it ({detail}).[/red]")
            console.print("[dim]This cannot be undone. Block/allow list entries are kept.[/dim]")
            confirm = Prompt.ask("Proceed?", choices=["y", "n"], default="n")
            if confirm != "y":
                console.print("[dim]Aborted — nothing deleted.[/dim]")
                return
        database.delete_ioc(value)
        console.print(f"[green]Deleted[/green] {value} ({detail})")
        return

    if action == 'reindex':
        # Pure side-table rebuild — does not touch enrichments. Safe to
        # run any time the extractor logic changes or the index gets out
        # of sync with the source rows.
        written = database.rebuild_field_index()
        console.print(f"[green]Indexed[/green] {written} field row(s)")
        return

    # No action → show help.
    console.print(
        "[yellow]cache: pick a subcommand — stats | prune | clear | delete | reindex[/yellow]"
    )


def handle_watch(args: argparse.Namespace) -> None:
    """Re-enrich a watchlist of IOCs and emit deltas.

    Iterates over IOCs in the local DB (optionally filtered to a single
    ``--case``), re-runs the enrichment pipeline with ``no_cache=True``,
    compares the new composite to the stored ``last_score``, and emits a
    delta event whenever ``|new - old| >= threshold``.

    Cron-friendly: with ``--json`` every delta is one JSON line on stdout,
    so wrappers can pipe into Telegram / Slack / Splunk / etc. Optional
    ``--webhook`` posts the same event to an HTTP endpoint.
    """
    database.init_db()
    iocs = database.list_iocs(case=args.case)
    if not iocs:
        target = f"case '{args.case}'" if args.case else "the watchlist"
        console.print(f"[dim]No IOCs in {target}[/dim]")
        return

    threshold = max(0, int(args.threshold))
    webhook = args.webhook

    deltas: list[dict[str, Any]] = []
    for row in iocs:
        value = row['value']
        ioc_type = row['type']
        prev = row.get('last_score')
        try:
            # A re-check compares scores over time: ask every source, so a
            # scarce one that was asked last time is not missing this time.
            result = enrich.enrich_ioc(value, ioc_type, no_cache=True, deep=True)
        except Exception as exc:
            err_console.print(f"[red]watch: {value} crashed — {exc}[/red]")
            continue
        if result.get('degraded'):
            # A throttled / timed-out opinion source makes the new composite
            # incomparable with the stored one — never alert on it.
            missing = ', '.join((result.get('unavailable') or {}).keys())
            err_console.print(f"[yellow]watch: {value} degraded ({missing}) — delta skipped[/yellow]")
            continue
        new = int(result.get('final_score') or 0)
        prev_int = int(prev) if prev is not None else 0
        delta = new - prev_int
        if abs(delta) < threshold:
            continue
        event = {
            'ioc': value,
            'type': ioc_type,
            'previous_score': prev_int if prev is not None else None,
            'new_score': new,
            'delta': delta,
            'risk_tier': score_mod.result_tier(result),
        }
        deltas.append(event)
        if webhook:
            from ..core import http as _http
            if not _http.post_webhook(webhook, event):
                err_console.print(f"[yellow]webhook post failed for {value}[/yellow]")
        if args.json:
            print(json.dumps(event))

    if not args.json:
        if not deltas:
            console.print(
                f"[dim]Watched {len(iocs)} IOCs — no deltas above threshold {threshold}[/dim]"
            )
            return
        from rich.table import Table
        t = Table(title=f"Score deltas (|Δ| >= {threshold})")
        t.add_column("IOC")
        t.add_column("Type")
        t.add_column("Was", justify="right")
        t.add_column("Now", justify="right")
        t.add_column("Δ", justify="right")
        for event in deltas:
            prev_str = "" if event['previous_score'] is None else str(event['previous_score'])
            sign = "+" if event['delta'] > 0 else ""
            t.add_row(event['ioc'], event['type'], prev_str, str(event['new_score']), f"{sign}{event['delta']}")
        console.print(t)


def handle_serve(args: argparse.Namespace) -> None:
    """Launch the FastAPI app under uvicorn.

    Imported lazily so the rest of the CLI doesn't pay the FastAPI /
    uvicorn import cost on every invocation. The ``--reload`` flag is
    intended for dev only; uvicorn requires an import-string target when
    reload is enabled, so we hand it ``ioc_tool.web.api:app`` in that
    case rather than the imported object.
    """
    import uvicorn

    if args.reload:
        uvicorn.run(
            "ioc_tool.web.api:app",
            host=args.host,
            port=args.port,
            reload=True,
        )
    else:
        from ioc_tool.web.api import app
        uvicorn.run(app, host=args.host, port=args.port)


def handle_shodan(args: argparse.Namespace) -> None:
    """Shodan-only host lookup for one IP."""
    target = args.target
    with console.status(f"[bold green]Asking Shodan about {target}...[/bold green]"):
        res = shodan_mod.host_search(target)

    if "error" in res:
        console.print(f"[red]Error: {res['error']}[/red]")
        return

    table = Table(title=f"Shodan Results: {target}", show_header=False, box=None)
    table.add_column("Field", style="bold cyan")
    table.add_column("Value")

    table.add_row("IP", str(res.get('ip_str', 'N/A')))
    table.add_row("Organization", str(res.get('org', 'N/A')))
    table.add_row("ISP", str(res.get('isp', 'N/A')))
    table.add_row("ASN", str(res.get('asn', 'N/A')))
    table.add_row(
        "Country",
        f"{res.get('country_name', 'N/A')} ({res.get('country_code', 'N/A')})",
    )
    table.add_row("City", str(res.get('city', 'N/A')))
    table.add_row("Operating System", str(res.get('os', 'N/A')))
    table.add_row("Last Update", str(res.get('last_update', 'N/A')))

    ports = res.get('ports', [])
    table.add_row("Open Ports", ", ".join(map(str, ports)) if ports else "None")

    hostnames = res.get('hostnames', [])
    table.add_row("Hostnames", ", ".join(hostnames) if hostnames else "None")

    domains = res.get('domains', [])
    table.add_row("Domains", ", ".join(domains) if domains else "None")

    vulns = res.get('vulns', [])
    if vulns:
        table.add_row("Vulnerabilities", f"[red]{', '.join(vulns)}[/red]")

    console.print(table)

    if 'data' in res:
        port_table = Table(title="Port Details", show_header=True, header_style="bold magenta")
        port_table.add_column("Port")
        port_table.add_column("Protocol")
        port_table.add_column("Product")
        port_table.add_column("Version")

        for item in res['data']:
            port = str(item.get('port', ''))
            proto = item.get('transport', '')
            product = item.get('product', '')
            version = item.get('version', '')
            port_table.add_row(port, proto, product, version)

        console.print(port_table)


# ---------------------------------------------------------------------------
# Argparse plumbing
# ---------------------------------------------------------------------------


_DEEP_HELP = (
    'Ask the scarce sources too (VirusTotal, Censys) whatever the free ones said. By default '
    'VirusTotal is skipped when the free sources already put the indicator in Critical, and '
    'Censys is asked only for an IP that scores Medium or higher.'
)


def _held_note(results: list[dict[str, Any]]) -> str | None:
    """One line on scarce sources that were not asked, or ``None`` when all were."""
    if len(results) == 1:
        held = results[0].get('held') or {}
        if not held:
            return None
        parts = ', '.join(f"{name} ({reason})" for name, reason in held.items())
        return f"Not asked, to save quota: {parts}. Add --deep to ask every source."
    counts: dict[str, int] = {}
    for res in results:
        for name in res.get('held') or {}:
            counts[name] = counts.get(name, 0) + 1
    if not counts:
        return None
    parts = ', '.join(
        f"{name} for {n} indicator{'s' if n != 1 else ''}" for name, n in sorted(counts.items())
    )
    return f"Not asked, to save quota: {parts}. Add --deep to ask every source."


_WAIT_HELP = (
    'Queue for rate-limited sources instead of giving up after 30 s, so results come back '
    'complete rather than degraded. A batch then runs 4 indicators at a time; expect about '
    'a minute per four VirusTotal lookups.'
)


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argparse parser with all subcommands.

    Factored out so tests can exercise parser construction and --help
    without touching the rest of the CLI surface (DB init, etc.).
    """
    parser_arg = argparse.ArgumentParser(
        prog="shadowscope",
        description="ShadowScope — IOC enrichment from the terminal",
    )
    parser_arg.add_argument(
        '--defang',
        action='store_true',
        default=False,
        help='Defang IOCs in printed output (e.g. 1.2.3.4 → 1[.]2[.]3[.]4) so reports are safe to share',
    )
    parser_arg.add_argument(
        '--summary',
        action='store_true',
        default=False,
        help='Append an LLM-generated natural-language verdict (requires local Ollama)',
    )
    parser_arg.add_argument(
        '--no-cache',
        dest='no_cache',
        action='store_true',
        default=False,
        help='Bypass the SQLite enrichment cache — every source refetches fresh data',
    )
    parser_arg.add_argument(
        '--wait',
        action='store_true',
        default=False,
        help=_WAIT_HELP,
    )
    parser_arg.add_argument(
        '--deep',
        action='store_true',
        default=False,
        help=_DEEP_HELP,
    )
    subparsers = parser_arg.add_subparsers(dest='command', metavar='<command>')

    # enrich
    p_enrich = subparsers.add_parser(
        'enrich',
        help='Enrich an IOC (IP / domain / URL / hash) or a file of IOCs',
    )
    p_enrich.add_argument(
        'ioc',
        nargs='?',
        default=None,
        help='IOC value to enrich (optional if -f is given). Pass "-" to read a text blob from stdin and auto-extract IOCs.',
    )
    p_enrich.add_argument(
        '-f', '--file',
        dest='file',
        default=None,
        help='Path to a file with one IOC per line',
    )
    p_enrich.add_argument(
        '--text',
        metavar='BLOB',
        default=None,
        help='Extract IOCs from a free-form text blob and enrich each (overrides positional ioc / -f)',
    )
    output_group = p_enrich.add_mutually_exclusive_group()
    output_group.add_argument(
        '--json',
        action='store_true',
        help='Output as JSON instead of rich table (stdout stays parse-clean)',
    )
    output_group.add_argument(
        '--csv',
        action='store_true',
        help='Output as CSV instead of rich table (stdout stays parse-clean)',
    )
    output_group.add_argument(
        '--stix',
        action='store_true',
        help='Output as STIX 2.1 bundle (indicator SDOs) for SIEM / TIP ingestion',
    )
    output_group.add_argument(
        '--md',
        action='store_true',
        help='Output as a Markdown report for case documentation',
    )
    # --summary is also exposed on the top-level parser (above) so it works
    # before the subcommand (`--summary enrich 8.8.8.8`); duplicating it on the
    # subparser keeps `enrich 8.8.8.8 --summary` working too. ``default=None``
    # ensures the subparser's value never overrides a top-level ``--summary``.
    p_enrich.add_argument(
        '--summary',
        action='store_true',
        default=argparse.SUPPRESS,
        help='Append an LLM-generated natural-language verdict (requires local Ollama)',
    )
    p_enrich.add_argument(
        '--no-cache',
        dest='no_cache',
        action='store_true',
        default=argparse.SUPPRESS,
        help='Bypass the SQLite enrichment cache — every source refetches fresh data',
    )
    p_enrich.add_argument(
        '--wait',
        action='store_true',
        default=argparse.SUPPRESS,
        help=_WAIT_HELP,
    )
    p_enrich.add_argument(
        '--deep',
        action='store_true',
        default=argparse.SUPPRESS,
        help=_DEEP_HELP,
    )
    p_enrich.add_argument(
        '--only',
        default=None,
        metavar='SOURCES',
        help=(
            'Ask only these sources (comma-separated, e.g. virustotal,otx). Every other source '
            'contributes its last stored answer and is not contacted; local checks always run'
        ),
    )
    p_enrich.add_argument(
        '--webhook',
        default=None,
        help=(
            'POST each enrichment result as JSON to this URL '
            '(falls back to $SHADOWSCOPE_WEBHOOK_URL, resolved at run '
            'time so wrapping scripts can set it after import). '
            'Failures are logged to stderr but never block CLI output.'
        ),
    )
    p_enrich.add_argument(
        '--webhook-concurrent',
        dest='webhook_concurrent',
        type=int,
        default=8,
        metavar='N',
        help=(
            'Parallel webhook workers (1-32, default 8). 1 = serial '
            'behaviour. The shared per-source rate-limiter remains the '
            'true governor — concurrency only controls how fast tokens '
            'can be drained from the bucket.'
        ),
    )

    # shodan
    p_shodan = subparsers.add_parser(
        'shodan',
        help='Shodan-only host lookup for an IP',
    )
    p_shodan.add_argument(
        'target',
        help='IP to look up via Shodan',
    )

    # show
    p_show = subparsers.add_parser(
        'show',
        help='Show cached enrichment details for a previously-enriched IOC',
    )
    p_show.add_argument(
        'ioc',
        help='IOC value to show',
    )
    p_show.add_argument(
        '--summary',
        action='store_true',
        default=argparse.SUPPRESS,
        help='Append an LLM-generated natural-language verdict (requires local Ollama)',
    )

    # cache — inspect / prune / clear the enrichment cache for the active
    # workspace. Nested subparsers so each action has its own flags without
    # polluting the top-level help.
    p_cache = subparsers.add_parser(
        'cache',
        help='Inspect, prune, or wipe the enrichment cache',
    )
    cache_sub = p_cache.add_subparsers(dest='cache_action')

    cache_sub.add_parser(
        'stats',
        help='Show row counts, on-disk size, and per-source breakdown',
    )

    p_cache_prune = cache_sub.add_parser(
        'prune',
        help='Delete rows older than --older-than (or RETENTION_DAYS env, default 90d)',
    )
    p_cache_prune.add_argument(
        '--older-than',
        default=None,
        help='Retention window (e.g. 90, 90d, 12h, 30m). Defaults to RETENTION_DAYS env or 90d',
    )
    p_cache_prune.add_argument(
        '--keep-last',
        type=int,
        default=0,
        help='After age-pruning, keep only the newest N rows per (ioc, source) pair',
    )
    p_cache_prune.add_argument(
        '--yes',
        action='store_true',
        default=False,
        help='Skip the confirmation prompt (for cron / scripts)',
    )

    p_cache_clear = cache_sub.add_parser(
        'clear',
        help='Wipe rows by source / by IOC / or all (exactly one filter required)',
    )
    p_cache_clear.add_argument('--source', default=None, help='Delete every row from this source')
    p_cache_clear.add_argument('--ioc', default=None, help='Delete every row for this IOC value')
    p_cache_clear.add_argument(
        '--all',
        action='store_true',
        default=False,
        help='Delete ALL enrichment rows (destructive — requires --yes for non-interactive use)',
    )
    p_cache_clear.add_argument(
        '--yes',
        action='store_true',
        default=False,
        help='Skip the confirmation prompt',
    )

    p_cache_delete = cache_sub.add_parser(
        'delete',
        help='Remove one indicator and everything stored about it (answers, notes, history, verdict)',
    )
    p_cache_delete.add_argument('ioc', help='The indicator to remove (defanged input is fine)')
    p_cache_delete.add_argument('--yes', action='store_true', default=False, help='Skip the confirmation prompt')

    cache_sub.add_parser(
        'reindex',
        help='Rebuild the enrichment_fields pivot index from the enrichments table',
    )

    # triage — rank the indicators of a log or report from local data
    p_triage = subparsers.add_parser(
        'triage',
        help='Rank the indicators in a file from local data only: block / watch / ignore / unknown',
    )
    p_triage.add_argument('file', help="Text file with indicators (a log, an alert, a report); '-' reads stdin")
    p_triage.add_argument(
        '--top', type=int, default=triage.TOP_DEFAULT,
        help=f'How many to show (default {triage.TOP_DEFAULT}; 0 = all)',
    )
    p_triage.add_argument(
        '--live', action='store_true', default=False,
        help='Second step: look the shown indicators up at the providers (spends API quota), then rank again',
    )
    p_triage.add_argument('--json', action='store_true', default=False, help='Print JSON')
    p_triage.add_argument('--defang', action='store_true', default=False, help='Defang indicators in the output')

    # feeds — the local copies of the abuse.ch dumps
    p_feeds = subparsers.add_parser(
        'feeds',
        help='Offline feeds: local copies of the URLhaus and ThreatFox dumps',
    )
    feeds_sub = p_feeds.add_subparsers(dest='feeds_action')
    p_feeds_status = feeds_sub.add_parser('status', help='Show which feeds are on this machine and how old')
    p_feeds_status.add_argument('--json', action='store_true', default=False, help='Print JSON')
    p_feeds_update = feeds_sub.add_parser(
        'update',
        help='Download the feeds (needs ABUSECH_AUTH_KEY) and the small lists now; skips what is still fresh',
    )
    p_feeds_update.add_argument(
        'feed', nargs='*', default=[],
        help='Which feeds (default: all): ' + ', '.join(feeds.FEEDS),
    )
    p_feeds_update.add_argument(
        '--force', action='store_true', default=False, help='Download even when the copy is still fresh',
    )
    p_feeds_update.add_argument('--json', action='store_true', default=False, help='Print JSON')

    # cases — list cases or list IOCs for a case
    p_cases = subparsers.add_parser(
        'cases',
        help='List cases / show IOCs in a specific case',
    )
    p_cases.add_argument(
        '--case',
        default=None,
        help='List IOCs in this case (default: list all cases)',
    )

    # history — show all past enrichments for an IOC, with ASCII sparkline
    p_history = subparsers.add_parser(
        'history',
        help='Show chronological enrichment history for an IOC',
    )
    p_history.add_argument('ioc', help='IOC value to look up')
    p_history.add_argument(
        '--source',
        default=None,
        help='Restrict history to a single source (e.g. VirusTotal)',
    )

    # diff — side-by-side compare two IOCs' module scores
    p_diff = subparsers.add_parser(
        'diff',
        help='Compare two IOCs side-by-side across every cached source',
    )
    p_diff.add_argument('ioc_a', help='First IOC')
    p_diff.add_argument('ioc_b', help='Second IOC')

    # watch — re-enrich a set of cached IOCs and emit deltas
    p_watch = subparsers.add_parser(
        'watch',
        help='Re-enrich cached IOCs and emit score deltas (cron-friendly)',
    )
    p_watch.add_argument(
        '--case',
        default=None,
        help='Restrict to IOCs tagged with this case (default: every IOC in the DB)',
    )
    p_watch.add_argument(
        '--threshold',
        type=int,
        default=10,
        help='Only emit deltas with |new - old| >= THRESHOLD (default: 10)',
    )
    p_watch.add_argument(
        '--webhook',
        default=None,
        help='POST each delta event to this URL as JSON',
    )
    p_watch.add_argument(
        '--json',
        action='store_true',
        default=False,
        help='Emit one JSON object per line on stdout (cron-friendly)',
    )

    # serve — REST API
    p_serve = subparsers.add_parser(
        'serve',
        help='Start the REST API server',
    )
    p_serve.add_argument(
        '--host',
        default='127.0.0.1',
        help='Bind address (default: 127.0.0.1)',
    )
    p_serve.add_argument(
        '--port',
        type=int,
        default=8765,
        help='Port (default: 8765)',
    )
    p_serve.add_argument(
        '--reload',
        action='store_true',
        help='Enable auto-reload (dev mode)',
    )

    # supervise — keep `serve` running (and optionally updated) from an autostart entry
    p_sup = subparsers.add_parser(
        'supervise',
        help='Keep the dashboard running in the background; restart it if it stops (see --update-hours)',
    )
    p_sup.add_argument('--host', default='127.0.0.1', help='Bind address (default: 127.0.0.1)')
    p_sup.add_argument('--port', type=int, default=8765, help='Port (default: 8765)')
    p_sup.add_argument(
        '--update-hours', type=float, default=0,
        help='Check the --source git checkout for updates every N hours and install them (default: 0 = never)',
    )
    p_sup.add_argument('--source', default=None, help='Git checkout ShadowScope was installed from (needed for updates)')
    p_sup.add_argument('--extras', default='', help='pip extras to keep installed on update, e.g. "mcp"')

    return parser_arg


def _read_text_lines(file_path: str) -> list[str]:
    """Read an IOC list regardless of the editor/shell that produced it.

    Windows PowerShell 5.1 ``>`` / ``Out-File`` writes UTF-16 LE with a BOM
    and Notepad may add a UTF-8 BOM; the platform default (cp1252) would
    turn either into garbage IOCs. Sniff the BOM, else assume UTF-8.
    """
    with open(file_path, "rb") as f:
        raw = f.read()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16", errors="replace")
    else:
        text = raw.decode("utf-8-sig", errors="replace")
    return text.splitlines()


def main() -> None:
    parser_arg = build_parser()
    args = parser_arg.parse_args()

    # No command (including no arguments at all): say what there is.
    if args.command is None:
        parser_arg.print_help()
        return

    # Named workspaces are gone. Someone who still sets the variable must
    # not be switched to the default database without being told.
    problem = database.removed_workspace_problem()
    if problem:
        err_console.print(f"[red]{problem}[/red]")
        sys.exit(2)

    # When the user wants machine-readable output, stdout is reserved
    # for the payload: the missing-keys warning goes to stderr so
    # JSON/CSV pipes stay parse-clean.
    machine_readable = bool(
        getattr(args, 'json', False) or getattr(args, 'csv', False)
    )

    database.init_db()
    check_config(quiet=machine_readable)

    if args.command == 'enrich':
        handle_enrich(args)
    elif args.command == 'shodan':
        handle_shodan(args)
    elif args.command == 'show':
        handle_show(args)
    elif args.command == 'serve':
        handle_serve(args)
    elif args.command == 'supervise':
        from ..core import supervisor

        sys.exit(supervisor.supervise(
            args.host, args.port, update_hours=args.update_hours, source=args.source, extras=args.extras,
        ))
    elif args.command == 'cases':
        handle_cases(args)
    elif args.command == 'watch':
        handle_watch(args)
    elif args.command == 'history':
        handle_history(args)
    elif args.command == 'diff':
        handle_diff(args)
    elif args.command == 'cache':
        handle_cache(args)
    elif args.command == 'feeds':
        handle_feeds(args)
    elif args.command == 'triage':
        handle_triage(args)
    else:
        parser_arg.print_help()


if __name__ == "__main__":
    main()
