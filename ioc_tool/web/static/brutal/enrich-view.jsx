// Brutalist — Enrich view: verdict line, evidence table and one context line on
// the first screen; everything else (analyst tools, radar, map, history,
// related indicators) in collapsed sections.

// Skeleton card shown between enrich-button press and the final event.
// While the stream is active, lists each source as it lands so the user
// sees concrete progress instead of an opaque spinner. Replaces the stale
// prior IOC view (which used to linger and felt broken on slow networks).
//
// ``landed`` = sources that returned data; ``skipped`` = sources that
// soft-failed (no API key, no data, etc). Both count toward the total so
// the "X/Y" counter doesn't stall halfway through.
function EnrichSkeleton({ ioc, fmt, landed, skipped, pending }) {
  const label = fmt ? fmt(ioc) : ioc;
  const landedList = Array.isArray(landed) ? landed : [];
  const skippedList = Array.isArray(skipped) ? skipped : [];
  const total = pending != null ? pending : null;
  const completed = landedList.length + skippedList.length;
  const remaining = total != null ? Math.max(0, total - completed) : 6;
  return (
    <div className="enrich-view enrich-skeleton" aria-busy="true">
      <section className="hero">
        <div className="hero-left">
          <div className="hero-ioc">{label}</div>
          <div className="hero-sub dim">
            {total != null
              ? `// streaming sources ${completed}/${total}`
              : "// enriching… waiting on sources"}
          </div>
        </div>
        <div className="hero-right">
          <div className="score-skel shimmer" />
        </div>
      </section>
      <div className="source-table-skel">
        {landedList.map((name) => (
          <div key={"done-" + name} className="source-row-skel done">
            <span className="skel-source-name">{name}</span>
            <span className="skel-source-tick">✓</span>
          </div>
        ))}
        {skippedList.map((name) => (
          <div key={"skip-" + name} className="source-row-skel skipped">
            <span className="skel-source-name dim">{name}</span>
            <span className="skel-source-tick dim">·</span>
          </div>
        ))}
        {Array.from({ length: remaining }).map((_, i) => (
          <div key={"pend-" + i} className="source-row-skel shimmer" />
        ))}
      </div>
    </div>
  );
}

function EnrichView({ ioc, fmt, llm, results, setResults, setActiveIocId, disabledSources, setDisabledSources, onPivot, onEnrich, enriching, clearRecentStrip, pendingIoc, streamProgress }) {
  // Instant feedback path: a fetch is in flight for an IOC that isn't the
  // currently active record, OR the active record is the streaming stub
  // (modules dict is being filled in piecewise). Render the skeleton with
  // live source-by-source progress instead of a 0-score partial view.
  const isStreamingStub = !!(ioc && ioc.streaming);
  const showSkeleton = isStreamingStub || (!!pendingIoc && (!ioc || ioc.ioc !== pendingIoc));
  if (showSkeleton) {
    const skelLabel = isStreamingStub ? ioc.ioc : pendingIoc;
    const landed = isStreamingStub ? Object.keys(ioc.modules || {}) : [];
    const skipped = isStreamingStub ? (ioc.skipped || []) : [];
    const pendingCount = streamProgress ? streamProgress.pending : null;
    return <EnrichSkeleton ioc={skelLabel} fmt={fmt} landed={landed} skipped={skipped} pending={pendingCount} />;
  }
  // Empty workspace (or strip just cleared) — render a prompt instead of
  // collapsing to a blank screen. The "/" key shortcut already focuses
  // the top input so the hint is actionable.
  if (!ioc) {
    return (
      <div className="enrich-view">
        <div className="recent-strip">
          <span className="recent-label">recent <span className="recent-count">0</span></span>
          <span className="recent-empty dim">// no enrichments cached — paste an IOC above to begin</span>
        </div>
      </div>
    );
  }

  const modules = Object.entries(ioc.modules);
  const heuristics = ioc.modules.Heuristics?.data || {};
  const flags = [];
  if (heuristics.nrd && heuristics.nrd.age_days != null && heuristics.nrd.age_days < 30) flags.push({ k: "NRD", v: `${heuristics.nrd.age_days}d`, score: heuristics.nrd.score });
  if (heuristics.dga && heuristics.dga.score >= 60) flags.push({ k: "DGA", v: `H=${heuristics.dga.entropy?.toFixed(1)}`, score: heuristics.dga.score });
  if (heuristics.typosquat) flags.push({ k: "TYPOSQUAT", v: `→ ${heuristics.typosquat.match}  d=${heuristics.typosquat.distance}`, score: heuristics.typosquat.score });
  if (heuristics.idn?.mixed_script) flags.push({ k: "IDN", v: `mixed-script`, score: heuristics.idn.score });

  // Compute the (possibly adjusted) composite score
  const adjustedScore = disabledSources.size > 0 ? window.recomputeComposite(ioc, disabledSources) : ioc.final_score;
  const sev = sevOfRecord(ioc, adjustedScore);
  const symbolicFlags = window.IOC_FLAGS(ioc);
  const hasGeo = !!(ioc.geo && (ioc.geo.lat != null || ioc.geo.country));

  const toggleSource = (name) => {
    const next = new Set(disabledSources);
    if (next.has(name)) next.delete(name); else next.add(name);
    setDisabledSources(next);
  };
  const resetSources = () => setDisabledSources(new Set());

  // ── First screen: what it is, why, and one line of context ────────────────
  const agreement = ioc.agreement || {};
  const strongest = modules
    .filter(([name, m]) => (m.score || 0) > 0 && !disabledSources.has(name))
    .sort((x, y) => y[1].score - x[1].score)[0];
  const allowed = ioc.listed && ioc.listed.list === "allow";
  const why = allowed
    ? "on your allowlist: nothing was looked up"
    : sev.label === "UNKNOWN" || !agreement.sources_total
      ? "no source has an opinion on it"
      : agreement.sources_flagged === 0
        ? (agreement.sources_total === 1
            ? "the one source with an opinion does not flag it"
            : `none of the ${agreement.sources_total} sources with an opinion flag it`)
          + (strongest ? ` · highest: ${strongest[0]} ${strongest[1].score}` : "")
        : `${agreement.sources_flagged} of ${agreement.sources_total} sources flag it` + (strongest ? ` · strongest: ${strongest[0]} ${strongest[1].score}` : "");
  const context = enrichContextBits(ioc, fmt);
  const threats = collectThreats(ioc);
  const noteCount = (ioc.notes || []).length;
  const analystSummary = [
    ioc.verdict && ioc.verdict.verdict ? `verdict: ${String(ioc.verdict.verdict).replace("_", " ")}` : "no verdict",
    noteCount ? `${noteCount} note${noteCount === 1 ? "" : "s"}` : "",
    ioc.case ? `case ${ioc.case}` : "",
    ioc.watch ? "watched" : "",
  ].filter(Boolean).join(" · ");
  const geoSummary = ioc.geo
    ? [[ioc.geo.city, ioc.geo.country_name || ioc.geo.country].filter(Boolean).join(", "), ioc.geo.org].filter(Boolean).join(" · ")
    : "";
  const hasShots = ["ip", "domain", "url"].includes(ioc.type) && !!ioc.modules.URLscan;

  const sourcesBlock = (
    <section className="sources-block">
          <div className="sec-head">
            <span className="sec-title glitch" data-text="SOURCE ATTRIBUTION">SOURCE ATTRIBUTION</span>
            <span className="sec-meta">{modules.length} answered{Object.keys(ioc.unavailable || {}).length > 0 ? ` · ${Object.keys(ioc.unavailable).length} unavailable` : ""}{Object.keys(ioc.held || {}).length > 0 ? ` · ${Object.keys(ioc.held).length} not asked` : ""} · ordered by score</span>
            <span className="sec-meta dim">click row → toggle inclusion</span>
          </div>
          <SourceTable
            modules={modules}
            disabledSources={disabledSources}
            toggleSource={toggleSource}
            ioc={ioc}
            onPivot={onPivot}
          />
        </section>
  );

  return (
    <div className="enrich-view">
      <div className="recent-strip">
        <span className="recent-label">recent <span className="recent-count">{results.length}</span></span>
        {results.slice(0, 8).map(r => {
          const s = sevOfRecord(r);
          return (
            <button key={r.id} className={`recent-pill ${r.id === ioc.id ? "on" : ""}`} onClick={() => setActiveIocId(r.id)}>
              <span className="recent-score" style={{ color: s.fg }}>{r.final_score}</span>
              <span className="recent-ioc">{fmt(r.ioc).length > 24 ? fmt(r.ioc).slice(0, 22) + "…" : fmt(r.ioc)}</span>
            </button>
          );
        })}
        {results.length > 0 && clearRecentStrip && (
          <button
            className="recent-clear"
            title="Clear the recent strip (view only — cached data stays in SQLite)"
            onClick={clearRecentStrip}
          >clear strip</button>
        )}
      </div>


      <section className="first-screen">
        <div className="verdict-line" style={{ borderLeftColor: sev.fg }}>
          <span className="vl-score" style={{ background: sev.fg }} data-score={adjustedScore} title="Composite score, 0 to 100">{adjustedScore}</span>
          <span className="vl-tier" style={{ color: sev.fg }}>{sev.label}</span>
          <span className="hero-type">{ioc.type.toUpperCase()}</span>
          <Copyable text={fmt(ioc.ioc)}>
            <span className="vl-ioc">{fmt(ioc.ioc)}</span>
          </Copyable>
          <span className="vl-why">{why}</span>
          {ioc.verdict && ioc.verdict.verdict && (
            <span className="vl-analyst" title={ioc.verdict.note || "your verdict"}>your verdict: <b>{String(ioc.verdict.verdict).replace("_", " ")}</b></span>
          )}
          <span className="vl-time dim">enriched <Relative iso={ioc.enriched_at} /></span>
        </div>

        {(symbolicFlags.length > 0 || ioc.degraded || Object.keys(ioc.held || {}).length > 0 || disabledSources.size > 0
          || (ioc.prev_score !== undefined && ioc.prev_score !== ioc.final_score) || ioc.case) && (
          <div className="verdict-notes">
            {symbolicFlags.length > 0 && <FlagStrip ioc={ioc} />}
            {disabledSources.size > 0 && (
              <div className="chip" title="The score above leaves out the sources you switched off in the table. Nothing is saved.">
                <b>ADJUSTED</b> · {disabledSources.size} source{disabledSources.size === 1 ? "" : "s"} left out
                <button type="button" onClick={resetSources}
                        style={{ marginLeft: 10, padding: "1px 8px", background: "transparent", color: "inherit", border: "1px solid currentColor", font: "inherit", cursor: "pointer" }}>reset</button>
              </div>
            )}
        {ioc.degraded && (
          <div className="chip" style={{ borderColor: "var(--med)", color: "var(--med)", display: "block", lineHeight: 1.5 }}
               title="These sources timed out, were rate-limited or errored. The score uses only the sources that answered and was not written to history. Re-enrich to retry.">
            <b>⚠ DEGRADED</b> · no answer from{" "}
            {Object.entries(ioc.unavailable || {}).map(([k, v]) => `${k} (${String(v).replace(/_/g, " ")})`).join(", ") || "one or more sources"}
            <span className="dim"> · score may be understated · not recorded in history</span>
            {onEnrich && (
              <button type="button" disabled={!!enriching}
                      onClick={() => onEnrich(ioc.ioc)}
                      title="Re-run this IOC. Sources that already answered come from the 24 h cache (no quota spent); only the ones that failed are fetched again."
                      style={{ marginLeft: 10, padding: "1px 8px", background: "transparent", color: "var(--med)", border: "1px solid var(--med)", font: "inherit", cursor: enriching ? "wait" : "pointer" }}>
                {enriching ? "retrying…" : "↻ retry failed sources"}
              </button>
            )}
          </div>
        )}
        {Object.keys(ioc.held || {}).length > 0 && (
          <div className="chip dim" style={{ display: "block", lineHeight: 1.5 }}
               title="Sources with a small quota are asked only when their answer can still matter. Not asked is not the same as no hit.">
            <b>NOT ASKED</b> · to save quota:{" "}
            {Object.entries(ioc.held).map(([k, v]) => `${k} (${String(v)})`).join(", ")}
            {onEnrich && (
              <button type="button" disabled={!!enriching}
                      onClick={() => onEnrich(ioc.ioc, { deep: true })}
                      title="Re-run this IOC and ask every source. Sources that already answered come from the 24 h cache."
                      style={{ marginLeft: 10, padding: "1px 8px", background: "transparent", color: "inherit", border: "1px solid currentColor", font: "inherit", cursor: enriching ? "wait" : "pointer" }}>
                {enriching ? "asking…" : "ask them"}
              </button>
            )}
          </div>
        )}
            {ioc.prev_score !== undefined && ioc.prev_score !== ioc.final_score && <DeltaChip prev={ioc.prev_score} curr={ioc.final_score} ioc={ioc} />}
            {ioc.case && <CaseChip caseId={ioc.case} />}
          </div>
        )}

        <div className="context-line">
          <span className="cl-label">CONTEXT</span>
          {context.length === 0
            ? <span className="dim">nothing on record beyond the sources above</span>
            : context.map((bit, i) => <span key={i} className="cl-bit">{bit}</span>)}
        </div>

        {sourcesBlock}
      </section>

      <div className="folds">
        <Fold id="analyst" title="ANALYST" summary={analystSummary}>
          <CaseAssignBar ioc={ioc} />
          <AnalystBar ioc={ioc} setResults={setResults} />
        </Fold>
        <Fold id="score" title="SCORE BREAKDOWN"
              summary={agreement.sources_total ? `${agreement.sources_flagged}/${agreement.sources_total} flagged · agreement ${agreement.consensus}` : "no opinions"}>
          <ConsensusChip a={ioc.agreement} ioc={ioc} />
          <SpiderChart ioc={ioc} sev={sev} disabledSources={disabledSources} />
          {ioc.type === "domain" && (
            <div className="hero-flags">
              <div className="flags-label">HEURISTICS · local signals</div>
              {flags.length === 0 && <div className="flags-empty">// no flags fired</div>}
              {flags.map((f, i) => {
                const explanation = window.HEUR_EXPLAIN[f.k] || "";
                const fullName = {
                  NRD: "Newly Registered Domain",
                  DGA: "Domain Generation Algorithm",
                  TYPOSQUAT: "Typosquat against brand",
                  IDN: "IDN homograph attack"
                }[f.k] || f.k;
                return (
                  <div key={i} className="flag-row" title={explanation}>
                    <span className="flag-k" style={{ color: sevOf(f.score).fg }}>{f.k}</span>
                    <span className="flag-v">
                      <span className="flag-fullname">{fullName}</span>
                      <span className="flag-detail dim">{f.v}</span>
                    </span>
                    <span className="flag-bar"><span style={{ width: `${f.score}%`, background: sevOf(f.score).fg }} /></span>
                    <span className="flag-score">{f.score}</span>
                  </div>
                );
              })}
            </div>
          )}
        </Fold>
        {threats.length > 0 && (
          <Fold id="threats" title="NAMED THREATS" summary={threats.slice(0, 4).map(t => t.value).join(" · ") + (threats.length > 4 ? ` · +${threats.length - 4}` : "")}>
            <NamedThreatStrip ioc={ioc} />
            <MitreStrip ioc={ioc} onPivot={onPivot} />
          </Fold>
        )}
        {hasGeo && (
          <Fold id="network" title="NETWORK · MAP" summary={geoSummary}>
            <div className="fold-pair">
              <IpCorePanel ioc={ioc} fmt={fmt} />
              <NetworkGeoPanel ioc={ioc} results={results} setActiveIocId={setActiveIocId} />
            </div>
          </Fold>
        )}
        {ioc.type === "cve" && (
          <Fold id="cve" title="CVE DETAIL" summary="description · CVSS vector · EPSS · KEV · affected products">
            <CveBlock ioc={ioc} />
          </Fold>
        )}
        {ioc.type === "hash" && (
          <Fold id="file" title="FILE DETAIL" summary="hashes · file type · names · detections">
            <HashCorePanel ioc={ioc} />
          </Fold>
        )}
        {ioc.type === "domain" && (
          <Fold id="domain" title="DOMAIN DETAIL" summary="DNS · TLS · categories · registration timeline · certificates">
            <DomainCorePanel ioc={ioc} />
            <WhoisTimeline ioc={ioc} fmt={fmt} />
            <CrtshBlock ioc={ioc} fmt={fmt} />
          </Fold>
        )}
        <Fold id="history" title="HISTORY" summary="score over time · dates the sources report · your actions">
          <ScoreHistorySparkline ioc={ioc} />
          <IocTimeline ioc={ioc} />
        </Fold>
        {hasShots && (
          <Fold id="screenshot" title="PAGE SCREENSHOT" summary="scans urlscan already holds; an image loads only when you ask">
            <ScreenshotBlock ioc={ioc} fmt={fmt} />
          </Fold>
        )}
        <Fold id="related" title="RELATED INDICATORS" summary="same network, domain, case, malware; local cache only">
          <PivotPanel ioc={ioc} results={results} setResults={setResults} setActiveIocId={setActiveIocId} onEnrich={onEnrich} fmt={fmt} />
        </Fold>
        {llm && (
          <Fold id="llm" title="AI SUMMARY" summary="local model" defaultOpen>
            <LlmVerdict ioc={ioc} fmt={fmt} sev={sev} />
          </Fold>
        )}
      </div>
    </div>
  );
}

// One collapsed section of the indicator page. Its body is mounted only while
// open, so a closed section costs no request and no layout. Open / closed is
// remembered per section (not per indicator) in localStorage.
function Fold({ id, title, summary, defaultOpen = false, children }) {
  const key = "ss_fold_" + id;
  const [open, setOpen] = React.useState(() => {
    try { const v = localStorage.getItem(key); return v == null ? defaultOpen : v === "1"; } catch (e) { return defaultOpen; }
  });
  const toggle = () => {
    const next = !open;
    try { localStorage.setItem(key, next ? "1" : "0"); } catch (e) {}
    setOpen(next);
  };
  return (
    <section className={`fold ${open ? "open" : ""}`} data-fold={id}>
      <button type="button" className="fold-head" aria-expanded={open} onClick={toggle}>
        <span className="fold-caret">{open ? "▾" : "▸"}</span>
        <span className="fold-title">{title}</span>
        {summary ? <span className="fold-sum dim">{summary}</span> : null}
      </button>
      {open && <div className="fold-body">{children}</div>}
    </section>
  );
}

// The one context line under the evidence table: where / whose / how old.
// Plain strings, most telling first; an empty list means nothing is known.
function enrichContextBits(ioc, fmt) {
  const bits = [];
  const core = ioc.core || {};
  const mods = ioc.modules || {};
  const day = (v) => (v ? String(v).slice(0, 10) : "");
  if (ioc.type === "ip") {
    const g = ioc.geo || {};
    const where = [g.city, g.country_name || g.country].filter(Boolean).join(", ");
    if (where) bits.push(where);
    const net = [g.asn, g.org].filter(Boolean).join(" ");
    if (net) bits.push(net);
    const host = (g.hostnames || []).filter(Boolean)[0];
    if (host) bits.push("rDNS " + fmt(host));
    const ports = (g.ports || []).length;
    if (ports) bits.push(`${ports} open port${ports === 1 ? "" : "s"}`);
  } else if (ioc.type === "domain") {
    // The registrar and the date sit under core.registration (WHOIS first, then VirusTotal).
    const reg = core.registration || {};
    const whois = (mods.WHOIS && mods.WHOIS.data) || {};
    const nrd = ((mods.Heuristics && mods.Heuristics.data) || {}).nrd || {};
    const created = reg.creation_date || whois.creation_date;
    if (reg.registrar) bits.push("registrar " + reg.registrar);
    if (created) bits.push("registered " + day(created) + (nrd.age_days != null ? ` (${nrd.age_days} d ago)` : ""));
    else if (nrd.age_days != null) bits.push(`${nrd.age_days} d old`);
    const records = (core.dns_records || []).length;
    if (records) bits.push(`${records} DNS record${records === 1 ? "" : "s"}`);
    const cn = core.tls && core.tls.issuer_cn;
    if (cn) bits.push("TLS by " + cn);
  } else if (ioc.type === "hash") {
    const fm = core.file_meta || {};
    const name = fm.meaningful_name || (fm.names || [])[0];
    if (name) bits.push(name);
    if (fm.file_type || fm.magika) bits.push(fm.file_type || fm.magika);
    if (fm.file_size != null) bits.push(fm.file_size < 1048576 ? `${(fm.file_size / 1024).toFixed(1)} KB` : `${(fm.file_size / 1048576).toFixed(2)} MB`);
    if (fm.first_submission) bits.push("first seen " + day(fm.first_submission));
  } else if (ioc.type === "cve") {
    const nvd = (mods.NVD && mods.NVD.data) || {};
    const cvss = ((((nvd.metrics || {}).cvssMetricV31 || [])[0] || {}).cvssData) || {};
    const epss = (mods.EPSS && mods.EPSS.data) || {};
    const kev = (mods.KEV && mods.KEV.data) || {};
    if (cvss.baseScore != null) bits.push(`CVSS ${cvss.baseScore}${cvss.baseSeverity ? " " + cvss.baseSeverity : ""}`);
    if (epss.epss != null) bits.push(`EPSS ${Math.round(epss.epss * 10000) / 100}%`);
    bits.push(kev.cveID || kev.vulnerabilityName ? "in CISA KEV" + (kev.knownRansomwareCampaignUse === "Known" ? " (ransomware use)" : "") : "not in CISA KEV");
    if (nvd.published) bits.push("published " + day(nvd.published));
  } else if (ioc.type === "url") {
    let host = "";
    try { host = new URL(ioc.ioc).hostname; } catch (e) {}
    if (host) bits.push("host " + fmt(host));
  } else if (ioc.type === "email") {
    const at = String(ioc.ioc).lastIndexOf("@");
    if (at > 0) bits.push("domain " + fmt(String(ioc.ioc).slice(at + 1)));
  }
  // "Emotet" and "win.emotet" are one family: keep the first spelling seen.
  const fam = [];
  const famSeen = new Set();
  collectThreats(ioc).filter(t => t.kind === "adversary" || t.kind === "family").forEach(t => {
    const key = t.value.toLowerCase().replace(/^[a-z]{2,6}\./, "");
    if (!famSeen.has(key)) { famSeen.add(key); fam.push(t.value); }
  });
  if (fam.length) bits.push("linked to " + fam.slice(0, 2).join(", "));
  return bits;
}

// SpiderChart — per-source score polygon. Honors disabled sources (greys out).
//
// Per-IOC-type allowlist: which sources actually express an OPINION
// on this kind of indicator's badness. Info-only / context sources
// (Shodan, IPinfo, AbstractAPI, crt.sh, ASN, Allowlist) never appear;
// type-irrelevant sources (AbuseIPDB on a domain, URLscan on a hash)
// are filtered too. The polygon then reflects the analysts' "did
// anyone with an opinion call this bad?" question.
const _SPIDER_RELEVANT_BY_TYPE = {
  ip:     new Set(["VirusTotal", "AbuseIPDB", "GreyNoise", "OTX",
                   "Pulsedive", "IPQS", "ThreatFox", "URLhaus",
                   "Feodo", "TOR", "AbstractAPI"]),
  domain: new Set(["VirusTotal", "OTX", "Pulsedive", "ThreatFox",
                   "URLhaus", "Heuristics", "WHOIS", "URLscan"]),
  url:    new Set(["VirusTotal", "OTX", "Pulsedive", "ThreatFox",
                   "URLhaus", "URLscan", "URL"]),
  hash:   new Set(["VirusTotal", "MalwareBazaar", "ThreatFox", "OTX",
                   "SSLBL", "YARAify"]),
  cve:    new Set(["NVD", "EPSS", "KEV"]),
  asn:    new Set(["ASN"]),
  // An address is judged by its own structure plus its domain's sources.
  email:  new Set(["Email", "VirusTotal", "OTX", "Pulsedive", "ThreatFox",
                   "URLhaus", "Heuristics", "WHOIS", "URLscan"]),
};


// Decorative type-glyph that sits at the spider chart center.
// Stylised so each IOC family has a distinct visual signature.
function SpiderTypeGlyph({ type, sev }) {
  const fg = sev?.fg || "var(--accent)";
  const cx = 140, cy = 132;
  const g = (children) => (
    <g className="spider-glyph-wrap" transform={`translate(${cx} ${cy})`}>
      <g className="spider-glyph">{children}</g>
    </g>
  );
  switch (type) {
    case "ip":
      return g(
        <>
          <circle r="14" fill="none" stroke={fg} strokeWidth="0.6" strokeDasharray="2 3" opacity="0.5" />
          <circle r="9"  fill="none" stroke={fg} strokeWidth="0.6" strokeDasharray="1 2" opacity="0.7" />
          <circle r="3"  fill={fg} opacity="0.85" />
          <line x1="-16" y1="0" x2="16" y2="0" stroke={fg} strokeWidth="0.5" opacity="0.35" />
          <line x1="0" y1="-16" x2="0" y2="16" stroke={fg} strokeWidth="0.5" opacity="0.35" />
        </>
      );
    case "domain":
      return g(
        <>
          <polygon points="0,-14 12,0 0,14 -12,0" fill="none" stroke={fg} strokeWidth="0.7" opacity="0.6" />
          <polygon points="0,-7 6,0 0,7 -6,0" fill={fg} opacity="0.85" />
          <text textAnchor="middle" y="2.5" fill="#0a0a0a" fontSize="6" fontWeight="800" fontFamily="JetBrains Mono">.</text>
        </>
      );
    case "url":
      return g(
        <>
          <rect x="-13" y="-5" width="26" height="10" rx="5" fill="none" stroke={fg} strokeWidth="0.7" opacity="0.6" />
          <circle cx="-7" cy="0" r="2" fill={fg} opacity="0.85" />
          <line x1="-3" y1="0" x2="11" y2="0" stroke={fg} strokeWidth="0.6" opacity="0.5" />
          <line x1="-3" y1="-2" x2="6" y2="-2" stroke={fg} strokeWidth="0.4" opacity="0.3" />
        </>
      );
    case "hash":
      return g(
        <>
          <line x1="-5" y1="-14" x2="-5" y2="14" stroke={fg} strokeWidth="1" opacity="0.7" />
          <line x1="5"  y1="-14" x2="5"  y2="14" stroke={fg} strokeWidth="1" opacity="0.7" />
          <line x1="-14" y1="-5" x2="14" y2="-5" stroke={fg} strokeWidth="1" opacity="0.7" />
          <line x1="-14" y1="5"  x2="14" y2="5"  stroke={fg} strokeWidth="1" opacity="0.7" />
          <text textAnchor="middle" y="2" fill={fg} fontSize="6" fontWeight="800" fontFamily="JetBrains Mono" opacity="0.6">SHA</text>
        </>
      );
    case "cve":
      return g(
        <>
          <polygon points="0,-14 13,9 -13,9" fill="none" stroke={fg} strokeWidth="0.8" opacity="0.65" />
          <line x1="0" y1="-5" x2="0" y2="4" stroke={fg} strokeWidth="1.4" />
          <circle cx="0" cy="7" r="1.1" fill={fg} />
        </>
      );
    default:
      return g(<circle r="3" fill={fg} opacity="0.6" />);
  }
}


function SpiderChart({ ioc, sev, disabledSources = new Set() }) {
  // Whitelist by IOC type. We render EVERY relevant source — sources that
  // returned nothing get a score-0 axis with a "no hit" marker so analysts
  // see what was queried, not just what fired. For unknown types we fall
  // back to "everything in modules that scored above 0".
  const relevant = _SPIDER_RELEVANT_BY_TYPE[ioc.type];
  let entries;
  if (relevant) {
    entries = Array.from(relevant).map(name => {
      const mod = ioc.modules[name];
      // missed = the source was relevant but never appeared in the response
      // (cache miss without a hit, or the source returned None). Render as
      // a 0-score axis with a distinctive marker.
      const missed = !mod;
      const down = missed && !!(ioc.unavailable || {})[name];
      // held = a scarce source that was not asked (source tiers): not a "no hit".
      const held = missed && !!(ioc.held || {})[name];
      return [name, mod || { score: 0, data: {}, missed: true, down, held }, missed];
    });
  } else {
    entries = Object.entries(ioc.modules)
      .filter(([, mod]) => mod.score > 0)
      .map(([name, mod]) => [name, mod, false]);
  }
  const N = entries.length;
  const cx = 140, cy = 132, R = 88;

  const angle = (i) => (i / N) * Math.PI * 2 - Math.PI / 2;
  const point = (i, frac) => ({
    x: cx + Math.cos(angle(i)) * R * frac,
    y: cy + Math.sin(angle(i)) * R * frac
  });

  const polyPoints = entries.map(([name, m], i) => {
    const frac = disabledSources.has(name) ? 0.015 : Math.max(0.015, m.score / 100);
    const p = point(i, frac);
    return `${p.x},${p.y}`;
  }).join(" ");

  const rings = [
    { frac: 0.2 }, { frac: 0.4 }, { frac: 0.6 }, { frac: 0.8 }, { frac: 1.0 }
  ];

  return (
    <div className="spider">
      <div className="spider-head">
        <span className="spider-title glitch" data-text="SOURCE PROFILE">SOURCE PROFILE</span>
        <span className="spider-meta">{N} axes · radius = score · type {ioc.type}</span>
      </div>
      <svg viewBox="0 0 280 280" preserveAspectRatio="xMidYMid meet" className={`spider-svg type-${ioc.type}`}>
        <defs>
          {/* Subtle radial glow under the polygon */}
          <radialGradient id={`spider-glow-${ioc.id || "x"}`} cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor={sev.fg} stopOpacity="0.18" />
            <stop offset="70%" stopColor={sev.fg} stopOpacity="0.02" />
            <stop offset="100%" stopColor={sev.fg} stopOpacity="0" />
          </radialGradient>
          {/* Radar sweep wedge — rotates around the chart center */}
          <radialGradient id={`spider-sweep-${ioc.id || "x"}`} cx="50%" cy="50%" r="50%">
            <stop offset="0%"   stopColor={sev.fg} stopOpacity="0.0" />
            <stop offset="60%"  stopColor={sev.fg} stopOpacity="0.08" />
            <stop offset="100%" stopColor={sev.fg} stopOpacity="0.22" />
          </radialGradient>
          {/* Diagonal hatch pattern for the outer ring */}
          <pattern id={`spider-hatch-${ioc.id || "x"}`} width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
            <line x1="0" y1="0" x2="0" y2="6" stroke="#2a2a2a" strokeWidth="0.7" />
          </pattern>
          {/* Scanline pattern — horizontal flicker lines */}
          <pattern id={`spider-scanlines-${ioc.id || "x"}`} width="4" height="4" patternUnits="userSpaceOnUse">
            <rect x="0" y="0" width="4" height="1" fill="#ffffff" fillOpacity="0.025" />
          </pattern>
        </defs>

        {/* Scope corner brackets — 4 L-shaped brackets framing the chart */}
        <g className="spider-brackets" stroke="#3a3a3a" strokeWidth="1.5" fill="none">
          <path d="M 22 22 L 22 36 M 22 22 L 36 22" />
          <path d="M 258 22 L 258 36 M 258 22 L 244 22" />
          <path d="M 22 242 L 22 228 M 22 242 L 36 242" />
          <path d="M 258 242 L 258 228 M 258 242 L 244 242" />
        </g>

        {/* Outer ring filled with subtle hatch */}
        <polygon
          points={entries.map((_, i) => { const p = point(i, 1.0); return `${p.x},${p.y}`; }).join(" ")}
          fill={`url(#spider-hatch-${ioc.id || "x"})`}
          fillOpacity="0.18"
          stroke="none"
        />

        {/* Radar sweep — rotating wedge that paints the polygon area */}
        <g className="spider-sweep" style={{ transformOrigin: `${cx}px ${cy}px` }}>
          <path
            d={`M ${cx} ${cy} L ${cx + R + 16} ${cy} A ${R + 16} ${R + 16} 0 0 1 ${cx + (R + 16) * Math.cos(Math.PI / 3.5)} ${cy + (R + 16) * Math.sin(Math.PI / 3.5)} Z`}
            fill={`url(#spider-sweep-${ioc.id || "x"})`}
          />
        </g>

        {/* Background type glyph at center */}
        <SpiderTypeGlyph type={ioc.type} sev={sev} />

        {rings.map(r => (
          <polygon key={r.frac}
            points={entries.map((_, i) => { const p = point(i, r.frac); return `${p.x},${p.y}`; }).join(" ")}
            fill="none"
            stroke={r.frac === 1 ? "#3a3a3a" : "#202020"}
            strokeWidth={r.frac === 1 ? 1.2 : 1}
          />
        ))}

        {/* Tick marks at each axis × ring intersection */}
        {entries.flatMap((_, i) =>
          [0.2, 0.4, 0.6, 0.8, 1.0].map(frac => {
            const a = angle(i);
            const inner = point(i, frac - 0.018);
            const outer = point(i, frac + 0.018);
            return (
              <line key={`tk-${i}-${frac}`}
                x1={inner.x} y1={inner.y} x2={outer.x} y2={outer.y}
                stroke="#3a3a3a" strokeWidth="1.2"
              />
            );
          })
        )}

        {/* Threshold rings */}
        <polygon
          points={entries.map((_, i) => { const p = point(i, 0.6); return `${p.x},${p.y}`; }).join(" ")}
          fill="none" stroke="#fb923c" strokeOpacity="0.35" strokeWidth="1" strokeDasharray="3 4"
        />
        <polygon
          className="spider-thresh-crit"
          points={entries.map((_, i) => { const p = point(i, 0.8); return `${p.x},${p.y}`; }).join(" ")}
          fill="none" stroke="#f43f5e" strokeOpacity="0.55" strokeWidth="1" strokeDasharray="3 4"
        />
        {[20, 40, 60, 80, 100].map((label, i) => (
          <text key={label} x={cx + 4} y={cy - R * (label/100) + 3} fill="#4a4a4a" fontFamily="JetBrains Mono" fontSize="7.5" letterSpacing="0.05em">{label}</text>
        ))}
        {entries.map(([name], i) => {
          const end = point(i, 1);
          return <line key={"a"+i} x1={cx} y1={cy} x2={end.x} y2={end.y} stroke="#2a2a2a" strokeWidth="1" />;
        })}
        {/* Center crosshair pip */}
        <circle cx={cx} cy={cy} r="1.6" fill="#3a3a3a" />
        <circle cx={cx} cy={cy} r="3.5" fill="none" stroke="#2a2a2a" strokeWidth="0.6" />
        {/* Score polygon with glow under — main draw layer */}
        <polygon
          className="spider-score-poly"
          points={polyPoints}
          fill={`url(#spider-glow-${ioc.id || "x"})`}
          stroke={sev.fg}
          strokeWidth="1.5"
          strokeLinejoin="miter"
        />
        {/* Chromatic-aberration ghosts — cyan and magenta channels
            offset during glitch frames for CRT/data-corruption feel */}
        <polygon
          className="spider-score-poly-cyan"
          points={polyPoints}
          fill="none"
          stroke="#3df6ff"
          strokeOpacity="0.0"
          strokeWidth="1.2"
          strokeLinejoin="miter"
        />
        <polygon
          className="spider-score-poly-magenta"
          points={polyPoints}
          fill="none"
          stroke="#ff3da7"
          strokeOpacity="0.0"
          strokeWidth="1.2"
          strokeLinejoin="miter"
        />
        {/* Glitch ghost — same polygon, slight offset, low opacity */}
        <polygon
          className="spider-score-poly-ghost"
          points={polyPoints}
          fill="none"
          stroke={sev.fg}
          strokeOpacity="0.4"
          strokeWidth="1"
          strokeLinejoin="miter"
        />
        {/* Scanline overlay — horizontal lines drift down the chart */}
        <rect className="spider-scanlines" x="20" y="20" width="240" height="240" fill={`url(#spider-scanlines-${ioc.id || "x"})`} pointerEvents="none" />
        {entries.map(([name, m, missed], i) => {
          const off = disabledSources.has(name);
          const frac = off ? 0.015 : Math.max(0.015, m.score / 100);
          const p = point(i, frac);
          const s = sevOf(m.score);
          const crit = !off && m.score >= 80;
          return (
            <g key={"v"+i}>
              {crit && (
                <circle cx={p.x} cy={p.y} r="7" fill="none" stroke={s.fg} strokeWidth="0.6" opacity="0.4">
                  <animate attributeName="r" values="4;9;4" dur="2.2s" repeatCount="indefinite" />
                  <animate attributeName="opacity" values="0.65;0;0.65" dur="2.2s" repeatCount="indefinite" />
                </circle>
              )}
              {missed ? (
                // Source was queried but returned no hit — hollow dashed marker.
                <circle cx={p.x} cy={p.y} r="3.5" fill="#0a0a0a" stroke="#5a5a5a" strokeWidth="1" strokeDasharray="1.5 1.5" />
              ) : (
                <rect x={p.x - 3} y={p.y - 3} width="6" height="6" fill="#0a0a0a" stroke={off ? "var(--line-2)" : s.fg} strokeWidth="1.5" />
              )}
            </g>
          );
        })}
        {entries.map(([name, m, missed], i) => {
          const a = angle(i);
          const labelP = point(i, 1.16);
          const c = Math.cos(a);
          const s2 = Math.sin(a);
          let anchor = "middle";
          if (c > 0.3) anchor = "start";
          else if (c < -0.3) anchor = "end";
          const dy = s2 > 0.5 ? 10 : s2 < -0.5 ? -2 : 4;
          const off = disabledSources.has(name);
          return (
            <g key={"t"+i} style={{ opacity: off ? 0.35 : (missed ? 0.55 : 1), textDecoration: off ? "line-through" : "none" }}>
              <text x={labelP.x} y={labelP.y + dy - 6} fill="#a8a8a8" fontFamily="JetBrains Mono" fontSize="9" letterSpacing="0.04em" textAnchor={anchor}>{name}</text>
              <text x={labelP.x} y={labelP.y + dy + 6}
                fill={m.down ? "var(--med)" : missed ? "#5a5a5a" : sevOf(m.score).fg}
                fontFamily="JetBrains Mono" fontSize="11" fontWeight="800" textAnchor={anchor}>
                {m.down ? "n/a" : m.held ? "not asked" : missed ? "no hit" : String(m.score).padStart(2, "0")}
              </text>
            </g>
          );
        })}
      </svg>
      <div className="spider-legend">
        <span><span className="swatch-line" style={{background: "#fb923c"}}/> threshold 60</span>
        <span><span className="swatch-line" style={{background: "#f43f5e"}}/> threshold 80</span>
      </div>
    </div>
  );
}

function ConsensusChip({ a, ioc }) {
  const colorMap = { high: "var(--safe)", medium: "var(--med)", low: "var(--high)", none: "var(--ink-3)" };
  const explain = `Consensus measures source agreement. ${a.sources_flagged} of ${a.sources_total} verdict sources scored ${a.flag_threshold || 40}+ (context-only sources such as Shodan, IPinfo, Censys, rDNS and PDNS are not counted). Each square is colored by that source's severity tier.`;

  // Per-square data: take top N source scores, pad with zeros so the
  // strip always has a.sources_total squares. Each square colored by
  // its own severity rather than a flat accent.
  const perSource = (() => {
    if (!ioc) return [];
    const scores = Object.entries(ioc.modules)
      .map(([name, m]) => ({ name, score: m.score || 0 }))
      .sort((x, y) => y.score - x.score);
    const out = [];
    for (let i = 0; i < a.sources_total; i++) {
      out.push(scores[i] || { name: "—", score: 0 });
    }
    return out;
  })();

  return (
    <div className="chip" title={explain}>
      <span className="chip-label">CONSENSUS</span>
      <div className="consensus-bar">
        {perSource.length > 0 ? perSource.map((src, i) => {
          const color = src.score > 0 ? sevOf(src.score).fg : null;
          return (
            <span
              key={i}
              className={src.score > 0 ? "on" : "off"}
              style={src.score > 0 ? { background: color, borderColor: color } : undefined}
              title={`${src.name}: ${src.score || "no opinion"}`}
            />
          );
        }) : Array.from({ length: a.sources_total }).map((_, i) => (
          <span key={i} className={i < a.sources_flagged ? "on" : "off"} />
        ))}
      </div>
      <span className="chip-val">{a.sources_flagged}/{a.sources_total} <span className="dim">flagged</span> · <b style={{color: colorMap[a.consensus]}}>{a.consensus}</b></span>
      <span className="chip-help" title={explain}>?</span>
    </div>
  );
}


function Sparkline({ values, color = "var(--ink-2)", width = 64, height = 18 }) {
  if (!values || values.length < 2) return null;
  const min = Math.min(...values);
  const max = Math.max(...values);
  const range = Math.max(1, max - min);
  const stepX = width / (values.length - 1);
  const pts = values.map((v, i) => {
    const x = i * stepX;
    const y = height - 2 - ((v - min) / range) * (height - 4);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(" ");
  const lastX = (values.length - 1) * stepX;
  const lastY = height - 2 - ((values[values.length - 1] - min) / range) * (height - 4);
  return (
    <svg className="sparkline" width={width} height={height} viewBox={`0 0 ${width} ${height}`} aria-hidden="true">
      <polyline
        points={pts}
        fill="none"
        stroke={color}
        strokeWidth="1.2"
        strokeLinejoin="miter"
        strokeLinecap="square"
      />
      <rect x={lastX - 1.5} y={lastY - 1.5} width="3" height="3" fill={color} />
    </svg>
  );
}

function DeltaChip({ prev, curr, ioc }) {
  const delta = curr - prev;
  if (delta === 0 && prev === 0) return null;
  const sign = delta >= 0 ? "+" : "−";
  const color = delta > 0 ? "var(--high)" : delta < 0 ? "var(--safe)" : "var(--ink-3)";
  const explain = `Change against the previously stored composite. Previous score was ${prev}/100; current is ${curr}/100. The real timeline is in SCORE HISTORY below.`;
  return (
    <div className="chip chip-delta" title={explain}>
      <span className="chip-label">SCORE Δ · vs previous</span>
      <span className="chip-val" style={{ color, fontWeight: 800 }}>{sign}{Math.abs(delta)}</span>
      <span className="chip-meta"><span className="dim">prev</span> {prev} <span className="dim">→</span> {curr}</span>
      <span className="chip-help" title={explain}>?</span>
    </div>
  );
}

function CaseChip({ caseId }) {
  // Case lookup is async via /api/ui/cases — for the inline chip we
  // just render the case label (== id under the current schema) and
  // skip the member count to avoid an extra round-trip per render.
  const explain = "This IOC is grouped under an investigation case. Open the Cases tab to see members.";
  return (
    <div className="chip" title={explain}>
      <span className="chip-label">CASE</span>
      <span className="chip-val">{caseId}</span>
      <span className="chip-help" title={explain}>?</span>
    </div>
  );
}

// Inline case-assignment input — drops the active IOC into a case
// label. Empty input + save = detach. Uses /api/ui/iocs/{value}/case.
// Autocomplete: native <datalist> populated from /api/ui/cases on first
// focus (lazy — keeps panel render cheap). Cuts typo-driven case sprawl
// by suggesting the canonical names already in the cache.
// Analyst's own layer on top of the computed score: a manual verdict, free
// notes and the watchlist switch. Nothing here changes the composite — the
// score is what the sources say, the verdict is what a person decided.
const VERDICT_OPTS = [
  { k: "malicious",      label: "MALICIOUS",      c: "var(--crit, #f43f5e)" },
  { k: "suspicious",     label: "SUSPICIOUS",     c: "var(--med)" },
  { k: "benign",         label: "BENIGN",         c: "var(--safe)" },
  { k: "false_positive", label: "FALSE POSITIVE", c: "var(--ink-2)" },
];

function AnalystBar({ ioc, setResults }) {
  const [verdict, setVerdict] = React.useState(ioc.verdict || null);
  const [notes, setNotes] = React.useState(ioc.notes || []);
  const [watch, setWatch] = React.useState(ioc.watch || null);
  const [draft, setDraft] = React.useState("");
  const [msg, setMsg] = React.useState(null);
  const [listed, setListed] = React.useState(ioc.listed || null);
  const [armed, setArmed] = React.useState(false);   // delete asks twice

  React.useEffect(() => {
    setListed(ioc.listed || null);
    setVerdict(ioc.verdict || null); setNotes(ioc.notes || []); setWatch(ioc.watch || null);
    setDraft(""); setMsg(null); setArmed(false);
  }, [ioc.id]);

  // Keep the strip record in step so switching IOCs and back keeps the state.
  const sync = (p) => { if (setResults) setResults(prev => prev.map(r => (r.id === ioc.id ? { ...r, ...p } : r))); };
  const call = (promise, onOk) => promise.then(r => { setMsg(null); onOk(r); }).catch(e => setMsg(String(e.message || e)));

  const pick = (k) => {
    const next = verdict && verdict.verdict === k ? null : k;
    call(window.ssApi("POST", "/api/ui/verdict", { ioc: ioc.ioc, verdict: next }),
      r => { setVerdict(r.verdict); sync({ verdict: r.verdict }); });
  };
  const addNote = () => {
    const body = draft.trim();
    if (!body) return;
    call(window.ssApi("POST", "/api/ui/notes", { ioc: ioc.ioc, body }),
      r => { setNotes(r.notes); sync({ notes: r.notes }); setDraft(""); });
  };
  const delNote = (id) => call(window.ssApi("DELETE", "/api/ui/notes/" + id),
    () => { const n = notes.filter(x => x.id !== id); setNotes(n); sync({ notes: n }); });
  const toggleWatch = () => {
    if (watch) {
      call(window.ssApi("DELETE", "/api/ui/watchlist?ioc=" + encodeURIComponent(ioc.ioc)),
        () => { setWatch(null); sync({ watch: null }); });
    } else {
      call(window.ssApi("POST", "/api/ui/watchlist", { ioc: ioc.ioc, threshold: 20 }),
        r => { setWatch(r.watch); sync({ watch: r.watch }); });
    }
  };

  const v = verdict && verdict.verdict;
  const clash = (v === "benign" || v === "false_positive") ? ioc.final_score >= 60
    : v === "malicious" ? ioc.final_score < 40 : false;
  const btn = (on, color) => ({
    padding: "2px 8px", font: "inherit", fontSize: 10.5, letterSpacing: "0.08em", cursor: "pointer",
    background: on ? color : "transparent", color: on ? "var(--bg)" : color,
    border: "1px solid " + color, fontWeight: on ? 800 : 600,
  });

  return (
    <div className="chip" style={{ display: "block", lineHeight: 1.7 }}>
      <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
        <span className="chip-label" title="Your own call. Stored next to the score; it never changes the score.">ANALYST VERDICT</span>
        {VERDICT_OPTS.map(o => (
          <button key={o.k} type="button" style={btn(v === o.k, o.c)} onClick={() => pick(o.k)}
                  title={v === o.k ? "click again to clear" : "set verdict"}>{o.label}</button>
        ))}
        <button type="button" style={{ ...btn(!!watch, "var(--accent)"), marginLeft: "auto" }} onClick={toggleWatch}
                title={watch ? "Stop watching" : "Add to the watchlist: re-checked from the Watch tab, alerts when the score moves by 20 or more"}>
          {watch ? "★ WATCHING" : "☆ WATCH"}
        </button>
      </div>
      {clash && (
        <div className="small" style={{ color: "var(--med)" }}>
          your verdict disagrees with the sources (score {ioc.final_score}) — add a note saying why
        </div>
      )}
      <div style={{ display: "flex", gap: 6, marginTop: 4 }}>
        <input value={draft} onChange={e => setDraft(e.target.value)} onKeyDown={e => { if (e.key === "Enter") addNote(); }}
               maxLength={2000} placeholder="add a note — what you found, what you did"
               style={{ flex: 1, minWidth: 0, background: "var(--bg)", color: "var(--ink)", border: "1px solid var(--line-2)", font: "inherit", padding: "2px 6px" }} />
        <button type="button" style={btn(false, "var(--ink-2)")} onClick={addNote} disabled={!draft.trim()}>ADD NOTE</button>
      </div>
      {notes.map(n => (
        <div key={n.id} className="small" style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
          <span className="dim" style={{ whiteSpace: "nowrap" }}>{String(n.created).slice(0, 16)}</span>
          <span style={{ flex: 1, overflowWrap: "anywhere" }}>{n.body}</span>
          <button type="button" onClick={() => delNote(n.id)} title="delete note"
                  style={{ background: "transparent", border: "none", color: "var(--ink-3)", cursor: "pointer", font: "inherit" }}>×</button>
        </div>
      ))}
      <div style={{ display: "flex", gap: 6, marginTop: 6, alignItems: "center" }}>
        <span className="chip-label" title="Everything known locally about this indicator, defanged, ready to share">REPORT</span>
        <button type="button" style={btn(false, "var(--ink-2)")} title="Download a Markdown report"
                onClick={() => call(window.ssReport("/api/ui/report?ioc=" + encodeURIComponent(ioc.ioc), "md"), () => {})}>.md</button>
        <button type="button" style={btn(false, "var(--ink-2)")} title="Open a printable page — use its button, then choose Save as PDF"
                onClick={() => call(window.ssReport("/api/ui/report?ioc=" + encodeURIComponent(ioc.ioc), "html"), () => {})}>PRINT / PDF</button>
      </div>
      <div style={{ display: "flex", gap: 6, marginTop: 6, alignItems: "center", flexWrap: "wrap" }}>
        <span className="chip-label" title="Your own blocklist / allowlist — manage all entries in the LISTS tab">YOUR LISTS</span>
        {listed ? (
          <React.Fragment>
            <span className="small" style={{ color: listed.list === "block" ? "var(--crit, #f43f5e)" : "var(--safe)", fontWeight: 700 }}>
              ON YOUR {listed.list === "block" ? "BLOCKLIST" : "ALLOWLIST"}
            </span>
            <span className="dim small">via {listed.pattern}{listed.note ? " · " + listed.note : ""}</span>
            <button type="button" style={btn(false, "var(--ink-2)")} title="Remove that entry (it may cover other indicators too)"
                    onClick={() => call(window.ssApi("DELETE", "/api/ui/lists/" + listed.id), () => { setListed(null); sync({ listed: null }); })}>REMOVE ENTRY</button>
          </React.Fragment>
        ) : (
          <React.Fragment>
            <button type="button" style={btn(false, "var(--crit, #f43f5e)")} title="Add this exact indicator to your blocklist — it will score 100"
                    onClick={() => call(window.ssApi("POST", "/api/ui/lists", { list: "block", pattern: ioc.ioc }), r => { setListed(r); sync({ listed: r }); })}>+ BLOCK</button>
            <button type="button" style={btn(false, "var(--safe)")} title="Add this exact indicator to your allowlist — no more lookups, scores 0"
                    onClick={() => call(window.ssApi("POST", "/api/ui/lists", { list: "allow", pattern: ioc.ioc }), r => { setListed(r); sync({ listed: r }); })}>+ ALLOW</button>
          </React.Fragment>
        )}
        {listed && <span className="dim small">· score updates on the next enrich or reload</span>}
      </div>
      <div style={{ display: "flex", gap: 6, marginTop: 6, alignItems: "center", flexWrap: "wrap" }}>
        <span className="chip-label" title="Remove this indicator and everything stored about it: source answers, notes, history, verdict, watch entry">STORED</span>
        {armed ? (
          <React.Fragment>
            <span className="small" style={{ color: "var(--crit, #f43f5e)", fontWeight: 700 }}>DELETE FOR GOOD?</span>
            <button type="button" style={btn(true, "var(--crit, #f43f5e)")} title="Cannot be undone"
                    onClick={() => call(window.ssApi("DELETE", "/api/ui/ioc?ioc=" + encodeURIComponent(ioc.ioc)),
                      () => { setArmed(false); if (setResults) setResults(prev => prev.filter(r => r.id !== ioc.id)); })}>YES, DELETE</button>
            <button type="button" style={btn(false, "var(--ink-2)")} onClick={() => setArmed(false)}>KEEP</button>
          </React.Fragment>
        ) : (
          <button type="button" style={btn(false, "var(--ink-2)")} title="Asks once more before anything is removed"
                  onClick={() => setArmed(true)}>DELETE INDICATOR</button>
        )}
      </div>
      {msg && <div className="small" style={{ color: "var(--bad, #ff7474)" }}>// {msg}</div>}
    </div>
  );
}

function CaseAssignBar({ ioc }) {
  const [value, setValue] = React.useState(ioc.case || "");
  const [busy, setBusy] = React.useState(false);
  const [msg, setMsg] = React.useState(null);
  const [cases, setCases] = React.useState(null); // null = not loaded yet
  const [recent, setRecent] = React.useState(() =>
    window.shadowscopeGetRecentCases ? window.shadowscopeGetRecentCases() : []
  );

  // Reset when the active IOC changes — otherwise typing into one
  // record would bleed into the next.
  React.useEffect(() => { setValue(ioc.case || ""); setMsg(null); }, [ioc.id]);

  // Lazy-load case names on first focus. window.shadowscopeCases hits
  // /api/ui/cases — payload is small (one entry per case). Failure is
  // silent — autocomplete is a nice-to-have, save still works.
  const loadCases = () => {
    if (cases !== null) return;          // already fetched / fetching
    setCases([]);                        // mark in-flight to dedupe
    if (!window.shadowscopeCases) return;
    window.shadowscopeCases()
      .then(rows => {
        const names = (rows || [])
          .map(c => c.id || c.case || "")
          .filter(Boolean);
        // Dedup + sort for stable suggestion order.
        setCases(Array.from(new Set(names)).sort());
      })
      .catch(() => setCases([]));        // swallow — fail-quiet
  };

  const save = () => {
    if (!window.shadowscopeSetCase) return;
    setBusy(true);
    setMsg(null);
    const submitted = value.trim();
    window.shadowscopeSetCase(ioc.ioc, submitted || null)
      .then(body => {
        setMsg(body.case ? `assigned · ${body.case}` : "detached");
        setTimeout(() => setMsg(null), 2200);
        // Refresh suggestions so the just-assigned case is in the list
        // next time the input gets focus.
        setCases(null);
        // Bump the just-used case to the top of the MRU list so the
        // next CaseAssignBar (this IOC or another) renders it first.
        if (body.case && window.shadowscopePushRecentCase) {
          const next = window.shadowscopePushRecentCase(body.case);
          setRecent(next);
        }
      })
      .catch(e => setMsg("err: " + (e.message || e).slice(0, 80)))
      .finally(() => setBusy(false));
  };

  const listId = `case-suggest-${ioc.id || "x"}`;

  // Build the datalist: MRU names first (in MRU order), then every
  // other case from the server, dedup'd case-insensitively so the same
  // label never renders twice.
  const ordered = React.useMemo(() => {
    const seen = new Set();
    const out = [];
    for (const name of recent || []) {
      const k = name.toLowerCase();
      if (seen.has(k)) continue;
      seen.add(k);
      out.push(name);
    }
    for (const name of cases || []) {
      const k = name.toLowerCase();
      if (seen.has(k)) continue;
      seen.add(k);
      out.push(name);
    }
    return out;
  }, [recent, cases]);

  return (
    <div className="case-assign">
      <span className="case-assign-label dim">case</span>
      <input
        className="case-assign-input"
        placeholder="campaign-name"
        value={value}
        onChange={e => setValue(e.target.value)}
        onFocus={loadCases}
        onKeyDown={e => { if (e.key === "Enter") save(); }}
        disabled={busy}
        list={listId}
        autoComplete="off"
      />
      {ordered.length > 0 && (
        <datalist id={listId}>
          {ordered.map(name => <option key={name} value={name} />)}
        </datalist>
      )}
      <button className="case-assign-save" onClick={save} disabled={busy}>save</button>
      {msg && <span className="case-assign-msg dim small">{msg}</span>}
    </div>
  );
}

// Source attribution table — per-source row with optional expand drawer.
// Clicking the source name toggles the drawer; clicking the row checkbox
// toggles inclusion in the composite (unchanged from previous behaviour).
function SourceTable({ modules, disabledSources, toggleSource, ioc, onPivot }) {
  const [expanded, setExpanded] = useState(new Set());

  const toggleExpand = (name) => {
    setExpanded(prev => {
      const next = new Set(prev);
      if (next.has(name)) next.delete(name); else next.add(name);
      return next;
    });
  };

  const sorted = modules.sort((a, b) => b[1].score - a[1].score);

  return (
    <table className="src-table">
      <thead>
        <tr>
          <th style={{ width: "3ch" }}></th>
          <th style={{ width: "14ch" }}>source</th>
          <th style={{ width: "9ch" }}>score</th>
          <th>detail</th>
          <th style={{ width: "8ch" }}>fetched</th>
          <th style={{ width: "3ch" }} title="expand to see raw response">raw</th>
        </tr>
      </thead>
      <tbody>
        {sorted.map(([name, mod]) => {
          const s = sevOf(mod.score);
          const off = disabledSources.has(name);
          const f = window.FRESHNESS(mod);
          const open = expanded.has(name);
          return (
            <React.Fragment key={name}>
              <tr className={`src-row ${mod.score === 0 ? "muted" : ""} ${off ? "off" : ""}`}>
                <td className="src-toggle" onClick={() => toggleSource(name)} title="toggle inclusion in composite">
                  <span className={`src-check ${off ? "off" : "on"}`}>{off ? "✕" : "✓"}</span>
                </td>
                <td className="src-name" onClick={() => toggleSource(name)}>{name}</td>
                <td className="src-score" style={{ color: off ? "var(--ink-3)" : s.fg }} onClick={() => toggleSource(name)}>
                  <span className="src-score-num">{String(mod.score).padStart(2, "0")}</span>
                  <span className="src-score-bar"><span style={{ width: `${mod.score}%`, background: off ? "var(--line-2)" : s.fg }} /></span>
                </td>
                <td className="src-detail" onClick={() => toggleSource(name)}>{renderSourceDetail(mod.detail, mod, onPivot)}</td>
                <td className={`src-fresh ${f && f.stale ? "stale" : ""}`} onClick={() => toggleSource(name)}
                    title={f ? `fetched ${mod.fetched_at}` : "computed locally, not cached"}>{f ? f.label : "—"}</td>
                <td className="src-expand-cell">
                  <button
                    type="button"
                    className={`src-expand ${open ? "open" : ""}`}
                    onClick={(e) => { e.stopPropagation(); toggleExpand(name); }}
                    title={open ? "collapse" : "expand raw data"}
                  >{open ? "−" : "+"}</button>
                </td>
              </tr>
              {open && (
                <tr className="src-drawer-row">
                  <td colSpan="6">
                    <SourceDrawer name={name} mod={mod} ioc={ioc} />
                  </td>
                </tr>
              )}
            </React.Fragment>
          );
        })}
      </tbody>
    </table>
  );
}

// Per-source raw-data drawer — surfaces the full enrichment payload for
// the source the user expanded. Renders source-specific highlight rows
// when the shape is known; falls back to a key/value list otherwise.
function SourceDrawer({ name, mod, ioc }) {
  const data = mod.data || {};
  const rows = [];

  // Common formatter for a key/value row.
  const KV = ({ k, v, copyable, mono }) => {
    if (v == null || v === "" || (Array.isArray(v) && v.length === 0)) return null;
    return (
      <div className="dr-kv">
        <span className="dr-k">{k}</span>
        <span className={`dr-v ${mono ? "mono" : ""}`}>
          {copyable ? <Copyable text={String(v)}>{String(v)}</Copyable> : Array.isArray(v) ? v.slice(0, 12).join(", ") : String(v)}
        </span>
      </div>
    );
  };

  switch (name) {
    case "VirusTotal": {
      const stats = data.last_analysis_stats || {};
      const total = Object.values(stats).reduce((a, b) => a + (Number(b) || 0), 0);
      const tags = data.tags || [];
      const cats = Object.values(data.categories || {}).filter(Boolean);
      const ptc = data.popular_threat_classification || {};
      const family = ptc.suggested_threat_label;
      const yaraHits = (data.crowdsourced_yara_results || []).slice(0, 5).map(y => y.rule_name || y.ruleset_name).filter(Boolean);
      rows.push(
        <KV k="engines" v={total ? `${stats.malicious || 0} malicious / ${stats.suspicious || 0} suspicious / ${total} total` : null} key="vt-eng" />,
        <KV k="reputation" v={data.reputation} key="vt-rep" />,
        <KV k="votes" v={data.total_votes ? `${data.total_votes.malicious || 0} bad · ${data.total_votes.harmless || 0} good` : null} key="vt-votes" />,
        <KV k="categories" v={cats.length ? Array.from(new Set(cats)) : null} key="vt-cat" />,
        <KV k="tags" v={tags} key="vt-tags" />,
        <KV k="family" v={family} key="vt-fam" />,
        <KV k="YARA" v={yaraHits} key="vt-yara" />,
        <KV k="JARM" v={data.jarm} mono key="vt-jarm" copyable />,
        <KV k="ASN owner" v={data.as_owner} key="vt-asn" />,
        <KV k="country" v={data.country} key="vt-country" />,
        <KV k="last submit" v={data.last_submission_date ? new Date(data.last_submission_date * 1000).toISOString().slice(0,10) : null} key="vt-ls" />,
        <KV k="names" v={(data.names || []).slice(0, 4)} key="vt-names" />,
        <KV k="SHA256" v={data.sha256} mono copyable key="vt-sha" />,
      );
      break;
    }
    case "AbuseIPDB":
      rows.push(
        <KV k="confidence" v={data.abuseConfidenceScore} key="ab-conf" />,
        <KV k="reports" v={data.totalReports ? `${data.totalReports} (${data.numDistinctUsers || "?"} reporters)` : null} key="ab-rep" />,
        <KV k="usage" v={data.usageType} key="ab-use" />,
        <KV k="ISP" v={data.isp} key="ab-isp" />,
        <KV k="domain" v={data.domain} key="ab-dom" />,
        <KV k="hostnames" v={data.hostnames} key="ab-hosts" />,
        <KV k="last report" v={data.lastReportedAt ? new Date(data.lastReportedAt).toISOString().slice(0, 10) : null} key="ab-last" />,
        <KV k="Tor" v={data.isTor ? "yes" : null} key="ab-tor" />,
      );
      break;
    case "Shodan":
      rows.push(
        <KV k="OS" v={data.os} key="sh-os" />,
        <KV k="ISP" v={data.isp} key="sh-isp" />,
        <KV k="org" v={data.org} key="sh-org" />,
        <KV k="ports" v={(data.ports || []).map(p => String(p))} key="sh-ports" />,
        <KV k="tags" v={data.tags} key="sh-tags" />,
        <KV k="hostnames" v={data.hostnames} key="sh-hosts" />,
        <KV k="last scan" v={data.last_update} key="sh-last" />,
      );
      break;
    case "GreyNoise":
      rows.push(
        <KV k="classification" v={data.classification} key="gn-cls" />,
        <KV k="noise" v={data.noise ? "yes (background scanner)" : null} key="gn-noise" />,
        <KV k="RIOT" v={data.riot ? "yes (trusted scanner)" : null} key="gn-riot" />,
        <KV k="name" v={data.name} key="gn-name" />,
        <KV k="last seen" v={data.last_seen} key="gn-ls" />,
        data.link && (
          <div className="dr-kv" key="gn-link">
            <span className="dr-k">link</span>
            <span className="dr-v"><a href={data.link} target="_blank" rel="noreferrer">view on GreyNoise ↗</a></span>
          </div>
        ),
      );
      break;
    case "OTX":
      {
        const pi = data.pulse_info || {};
        const pulses = (pi.pulses || []).slice(0, 5);
        rows.push(
          <KV k="pulses" v={pi.count} key="otx-cnt" />,
          <KV k="reputation" v={data.reputation} key="otx-rep" />,
          <KV k="false positive" v={data.false_positive ? "yes" : null} key="otx-fp" />,
        );
        if (pulses.length) {
          rows.push(
            <div className="dr-kv dr-stack" key="otx-pulses">
              <span className="dr-k">recent</span>
              <span className="dr-v dr-stack-v">
                {pulses.map((p, i) => (
                  <span key={i} className="otx-pulse">
                    <b>{p.name || "(unnamed)"}</b>
                    {p.adversary && <span className="dr-pulse-adv"> · {p.adversary}</span>}
                    {p.malware_families && p.malware_families.length > 0 && (
                      <span className="dr-pulse-mw"> · {p.malware_families.slice(0,2).map(m=>m.display_name||m.target||m).join(", ")}</span>
                    )}
                  </span>
                ))}
              </span>
            </div>
          );
        }
      }
      break;
    case "Pulsedive":
      {
        const threats = (data.threats || []).map(t => (typeof t === "string" ? t : t.name)).filter(Boolean);
        const feeds = (data.feeds || []).map(f => (typeof f === "string" ? f : f.name)).filter(Boolean);
        rows.push(
          <KV k="risk" v={data.risk} key="pd-risk" />,
          <KV k="recommended" v={data.risk_recommended} key="pd-rec" />,
          <KV k="threats" v={threats} key="pd-thr" />,
          <KV k="feeds" v={feeds} key="pd-feeds" />,
          <KV k="added" v={data.stamp_added} key="pd-add" />,
          <KV k="last seen" v={data.stamp_seen} key="pd-seen" />,
        );
      }
      break;
    case "WHOIS":
      rows.push(
        <KV k="registrar" v={data.registrar} key="w-reg" />,
        <KV k="created" v={Array.isArray(data.creation_date) ? data.creation_date[0] : data.creation_date} key="w-cd" />,
        <KV k="updated" v={Array.isArray(data.updated_date) ? data.updated_date[0] : data.updated_date} key="w-ud" />,
        <KV k="expires" v={Array.isArray(data.expiration_date) ? data.expiration_date[0] : data.expiration_date} key="w-ex" />,
        <KV k="name servers" v={data.name_servers} key="w-ns" />,
        <KV k="status" v={data.status} key="w-st" />,
        <KV k="DNSSEC" v={data.dnssec} key="w-ds" />,
        <KV k="org" v={data.org} key="w-org" />,
        <KV k="country" v={data.country} key="w-c" />,
      );
      break;
    case "crt.sh":
      {
        const subs = (data.unique_subdomains || []).slice(0, 12);
        const recent = data.most_recent || {};
        rows.push(
          <KV k="certs total" v={data.total} key="cs-total" />,
          <KV k="subdomains" v={data.subdomain_count} key="cs-subs" />,
          <KV k="most recent" v={recent.not_before} key="cs-mr" />,
          <KV k="issuer" v={recent.issuer} key="cs-iss" />,
        );
        if (subs.length) {
          rows.push(
            <div className="dr-kv dr-stack" key="cs-list">
              <span className="dr-k">sample</span>
              <span className="dr-v dr-stack-v">
                {subs.map(s => <span key={s} className="dr-sub">{s}</span>)}
              </span>
            </div>
          );
        }
      }
      break;
    case "URLscan":
      {
        const res = (data.results || []).slice(0, 5);
        rows.push(
          <KV k="scans" v={data.total} key="us-total" />,
        );
        if (res.length) {
          rows.push(
            <div className="dr-kv dr-stack" key="us-list">
              <span className="dr-k">recent</span>
              <span className="dr-v dr-stack-v">
                {res.map((r, i) => {
                  const t = r.task || {};
                  const v = (r.verdicts || {}).overall || {};
                  return (
                    <span key={i} className={`us-scan ${v.malicious ? "bad" : ""}`}>
                      <span className="us-when">{t.time ? t.time.slice(0,10) : "?"}</span>
                      <span className="us-url">{(r.page || {}).url || t.url || ""}</span>
                      {v.malicious && <span className="us-verdict">MAL</span>}
                    </span>
                  );
                })}
              </span>
            </div>
          );
        }
      }
      break;
    case "NVD":
      {
        const desc = (data.descriptions || []).find(d => d.lang === "en");
        const cvss = ((data.metrics || {}).cvssMetricV31 || [])[0] || {};
        const cwes = (data.weaknesses || []).flatMap(w => (w.description || []).map(d => d.value));
        const refs = (data.references || []).slice(0, 5);
        rows.push(
          <KV k="CVSS v3.1" v={cvss.cvssData ? `${cvss.cvssData.baseScore} / ${cvss.cvssData.baseSeverity}` : null} key="nv-cvss" />,
          <KV k="vector" v={cvss.cvssData?.vectorString} mono key="nv-vec" />,
          <KV k="CWE" v={cwes} key="nv-cwe" />,
          <KV k="published" v={(data.published || "").slice(0, 10)} key="nv-pub" />,
        );
        if (desc) rows.push(
          <div className="dr-kv dr-stack" key="nv-desc">
            <span className="dr-k">description</span>
            <span className="dr-v dr-stack-v"><span className="dr-desc">{desc.value}</span></span>
          </div>
        );
        if (refs.length) rows.push(
          <div className="dr-kv dr-stack" key="nv-refs">
            <span className="dr-k">refs</span>
            <span className="dr-v dr-stack-v">
              {refs.map((r, i) => <a key={i} href={r.url} target="_blank" rel="noreferrer" className="dr-ref">{(r.tags || ["link"]).join(",")} → {r.url}</a>)}
            </span>
          </div>
        );
      }
      break;
    case "EPSS":
      rows.push(
        <KV k="probability" v={data.epss ? (Math.round(data.epss * 10000) / 100) + "%" : null} key="ep-p" />,
        <KV k="percentile" v={data.percentile ? (Math.round(data.percentile * 10000) / 100) + "%" : null} key="ep-pct" />,
        <KV k="date" v={data.date} key="ep-d" />,
      );
      break;
    case "KEV":
      rows.push(
        <KV k="vendor" v={data.vendorProject} key="k-v" />,
        <KV k="product" v={data.product} key="k-p" />,
        <KV k="name" v={data.vulnerabilityName} key="k-n" />,
        <KV k="added" v={data.dateAdded} key="k-da" />,
        <KV k="due" v={data.dueDate} key="k-due" />,
        <KV k="ransomware" v={data.knownRansomwareCampaignUse === "Known" ? "YES — known in ransomware campaigns" : null} key="k-r" />,
        data.shortDescription && (
          <div className="dr-kv dr-stack" key="k-d">
            <span className="dr-k">summary</span>
            <span className="dr-v dr-stack-v"><span className="dr-desc">{data.shortDescription}</span></span>
          </div>
        ),
      );
      break;
    case "URLhaus":
      rows.push(
        <KV k="threat" v={data.threat} key="uh-t" />,
        <KV k="status" v={data.url_status} key="uh-s" />,
        <KV k="tags" v={data.tags} key="uh-tg" />,
        <KV k="first seen" v={data.date_added} key="uh-fs" />,
      );
      break;
    case "ThreatFox":
      rows.push(
        <KV k="malware" v={data.malware} key="tf-m" />,
        <KV k="confidence" v={data.confidence_level} key="tf-c" />,
        <KV k="threat type" v={data.threat_type} key="tf-tt" />,
        <KV k="reporter" v={data.reporter} key="tf-r" />,
        <KV k="first seen" v={data.first_seen} key="tf-fs" />,
      );
      break;
    case "AbstractAPI":
      {
        const sec = data.security || {};
        const loc = data.location || {};
        const asn = data.asn || {};
        const company = data.company || {};
        const tz = data.timezone || {};
        rows.push(
          <KV k="country"  v={loc.country ? `${loc.country_code || ""} ${loc.country}` : null} key="ab-c" />,
          <KV k="city"     v={loc.city ? `${loc.city}${loc.region ? " · " + loc.region : ""}` : null} key="ab-city" />,
          <KV k="postal"   v={loc.postal_code} key="ab-p" />,
          <KV k="coords"   v={loc.latitude != null ? `${loc.latitude}, ${loc.longitude}` : null} mono key="ab-co" />,
          <KV k="continent" v={loc.continent ? `${loc.continent_code || ""} ${loc.continent}` : null} key="ab-cont" />,
          <KV k="EU"       v={loc.is_country_eu ? "yes" : null} key="ab-eu" />,
          <KV k="timezone" v={tz.name ? `${tz.name} (UTC${tz.utc_offset >= 0 ? "+" : ""}${tz.utc_offset})` : null} key="ab-tz" />,
          <KV k="local time" v={tz.local_time} mono key="ab-lt" />,
          <KV k="ASN"      v={asn.asn ? `AS${asn.asn} · ${asn.name || ""}` : null} key="ab-asn" />,
          <KV k="ASN type" v={asn.type} key="ab-ast" />,
          <KV k="company"  v={company.name} key="ab-comp" />,
          <KV k="Tor"      v={sec.is_tor ? "yes" : null} key="ab-tor" />,
          <KV k="VPN"      v={sec.is_vpn ? "yes" : null} key="ab-vpn" />,
          <KV k="proxy"    v={sec.is_proxy ? "yes" : null} key="ab-prx" />,
          <KV k="relay"    v={sec.is_relay ? "yes" : null} key="ab-rly" />,
          <KV k="hosting"  v={sec.is_hosting ? "yes" : null} key="ab-hst" />,
          <KV k="mobile"   v={sec.is_mobile ? "yes" : null} key="ab-mob" />,
          <KV k="abuse"    v={sec.is_abuse ? "yes" : null} key="ab-ab" />,
        );
      }
      break;
    case "Heuristics":
      Object.entries(data).forEach(([k, v]) => {
        if (!v || typeof v !== "object") return;
        rows.push(
          <div className="dr-kv dr-stack" key={`h-${k}`}>
            <span className="dr-k">{k.toUpperCase()}</span>
            <span className="dr-v dr-stack-v"><span className="mono">{JSON.stringify(v)}</span></span>
          </div>
        );
      });
      break;
    default:
      // Unknown source — fall back to the first few keys raw.
      Object.entries(data).slice(0, 10).forEach(([k, v]) => {
        rows.push(<KV k={k} v={typeof v === "object" ? JSON.stringify(v).slice(0, 120) : v} key={"d-"+k} />);
      });
  }

  const finalRows = rows.filter(Boolean);
  return (
    <div className="src-drawer">
      <div className="dr-head">
        <span className="dr-title">{name} · raw</span>
        <span className="dr-meta dim">{Object.keys(data).length} fields cached</span>
      </div>
      {finalRows.length === 0 ? <div className="dim">// no data fields populated for this source</div> : finalRows}
    </div>
  );
}

function Copyable({ text, children }) {
  const [copied, setCopied] = useState(false);
  return (
    <span className="copyable" onClick={() => { navigator.clipboard?.writeText(text); setCopied(true); setTimeout(() => setCopied(false), 1200); }}>
      {children}
      <span className={`copy-glyph ${copied ? "ok" : ""}`}>{copied ? "✓" : "⧉"}</span>
    </span>
  );
}

function Relative({ iso }) {
  const d = new Date(iso);
  const now = new Date();
  const diff = Math.max(1, (now - d) / 1000);
  let label;
  if (diff < 60) label = `${Math.floor(diff)}s ago`;
  else if (diff < 3600) label = `${Math.floor(diff / 60)}m ago`;
  else label = `${Math.floor(diff / 3600)}h ago`;
  return <span title={iso}>{label}</span>;
}

function LlmVerdict({ ioc, fmt, sev }) {
  return (
    <section className="llm-block">
      <div className="sec-head">
        <span className="sec-title glitch" data-text="NARRATIVE VERDICT">NARRATIVE VERDICT</span>
        <span className="sec-meta dim">optional · LLM-generated · NOT part of composite score</span>
      </div>
      <div className="llm-body">
        <p>
          The indicator <b style={{ color: sev.fg }}>{fmt(ioc.ioc)}</b> resolves to a <b>{sev.label.toLowerCase()}</b> risk
          posture. {ioc.agreement.sources_flagged} of {ioc.agreement.sources_total} sources flagged it, with
          {" "}<b>{ioc.agreement.consensus}</b> consensus.{" "}
          {ioc.modules.URLhaus?.score > 0 && <>URLhaus tags it as <b>{ioc.modules.URLhaus.data?.threat || "malicious"}</b>. </>}
          {ioc.modules.Heuristics?.data?.typosquat && <>Local heuristics detected a typosquat against <b>{ioc.modules.Heuristics.data.typosquat.match}</b>. </>}
          {ioc.modules.Heuristics?.data?.nrd?.age_days < 30 && <>The domain is newly registered ({ioc.modules.Heuristics.data.nrd.age_days}d). </>}
          Recommend block at egress and pivot on related infrastructure.
        </p>
        <p className="llm-cite dim">// generated by local llm · do not paste into reports unverified</p>
      </div>
    </section>
  );
}

// ─────────── Score history sparkline ───────────
//
// Inline SVG line graph of /api/ui/score_history points for the active
// IOC. Hand-rolled (no chart library) to match the rest of the dashboard
// and stay under ~50 lines. Empty state renders a one-liner so analysts
// know the IOC predates the snapshot table rather than wondering why
// the panel is blank.
function ScoreHistorySparkline({ ioc }) {
  const [data, setData] = React.useState(null);     // null = loading
  const [err, setErr] = React.useState(null);
  // hoverIdx = index of the snapped data point under the cursor (null = no hover).
  const [hoverIdx, setHoverIdx] = React.useState(null);
  const wrapRef = React.useRef(null);

  React.useEffect(() => {
    setData(null);
    setErr(null);
    if (!ioc || !ioc.ioc || !window.shadowscopeScoreHistory) return;
    let cancelled = false;
    window.shadowscopeScoreHistory(ioc.ioc, 50)
      .then((body) => { if (!cancelled) setData(body || { points: [] }); })
      .catch((e) => { if (!cancelled) setErr(String(e.message || e)); });
    return () => { cancelled = true; };
  }, [ioc && ioc.ioc]);

  const points = (data && data.points) || [];
  const W = 600, H = 80, PAD_X = 8, PAD_Y = 6;

  // Pre-compute pixel coords once so both the path and the hover marker
  // agree on point positions (viewBox coords, not screen pixels).
  const coords = React.useMemo(() => {
    if (points.length === 0) return [];
    const maxScore = Math.max(100, ...points.map(p => p.score || 0));
    const n = points.length;
    return points.map((p, i) => {
      const x = n === 1 ? W / 2 : PAD_X + ((W - 2 * PAD_X) * i) / (n - 1);
      const y = H - PAD_Y - ((H - 2 * PAD_Y) * (p.score || 0)) / maxScore;
      return { x, y };
    });
  }, [points]);

  const path = React.useMemo(() => coords.map(
    (c, i) => `${i === 0 ? "M" : "L"}${c.x.toFixed(1)},${c.y.toFixed(1)}`
  ).join(" "), [coords]);

  // Map cursor X (screen) → nearest data point index. Snap-to-point is
  // simpler than tracking continuous X and matches how analysts read
  // discrete daily snapshots.
  const onMove = React.useCallback((e) => {
    if (!wrapRef.current || coords.length === 0) return;
    const rect = wrapRef.current.getBoundingClientRect();
    if (rect.width === 0) return;
    const localX = e.clientX - rect.left;
    const vbX = (localX / rect.width) * W;          // map screen → viewBox
    let best = 0, bestD = Infinity;
    for (let i = 0; i < coords.length; i++) {
      const d = Math.abs(coords[i].x - vbX);
      if (d < bestD) { bestD = d; best = i; }
    }
    setHoverIdx(best);
  }, [coords]);

  const onLeave = React.useCallback(() => setHoverIdx(null), []);

  const hovered = hoverIdx !== null ? points[hoverIdx] : null;
  const hoveredCoord = hoverIdx !== null ? coords[hoverIdx] : null;
  // Position the floating div using viewBox→percent so it tracks the
  // marker even as the SVG scales responsively.
  const tipLeftPct = hoveredCoord ? (hoveredCoord.x / W) * 100 : 0;
  const tipTopPct = hoveredCoord ? (hoveredCoord.y / H) * 100 : 0;

  return (
    <section className="score-history-block" style={{ padding: "8px 12px", borderTop: "1px solid var(--line)" }}>
      <div className="sec-head">
        <span className="sec-title">SCORE HISTORY</span>
        <span className="sec-meta dim">
          {err ? `// ${err}` : data === null ? "// loading…" : `${points.length} snapshot${points.length === 1 ? "" : "s"}`}
        </span>
      </div>
      {data !== null && points.length === 0 && !err && (
        <div className="dim small" style={{ padding: "8px 0" }}>
          // no snapshots yet{ioc.degraded ? " — degraded runs are not recorded (a missing source would fake a score change)" : " — recorded on each complete enrichment"}
        </div>
      )}
      {points.length > 0 && (
        <div ref={wrapRef}
             className="score-history-wrap"
             style={{ position: "relative" }}
             onMouseMove={onMove}
             onMouseLeave={onLeave}>
          <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none"
               style={{ width: "100%", height: H, display: "block",
                        background: "var(--bg-2)", border: "1px solid var(--line)" }}>
            <path d={path} fill="none" stroke="var(--accent)" strokeWidth="1.5" />
            {hoveredCoord && (
              <circle cx={hoveredCoord.x} cy={hoveredCoord.y} r="2.5"
                      fill="var(--accent)" stroke="var(--ink)" strokeWidth="0.5"
                      vectorEffect="non-scaling-stroke" />
            )}
          </svg>
          {hovered && (
            <div className="score-history-tooltip"
                 style={{
                   position: "absolute",
                   left: `${tipLeftPct}%`,
                   top: `${tipTopPct}%`,
                   transform: tipLeftPct > 70
                     ? "translate(-100%, -100%) translate(-6px, -6px)"
                     : "translate(0, -100%) translate(6px, -6px)",
                   background: "var(--bg-2)",
                   border: "1px solid var(--line-2)",
                   color: "var(--ink)",
                   font: "11px/1.3 ui-monospace, Menlo, monospace",
                   padding: "3px 6px",
                   pointerEvents: "none",
                   whiteSpace: "nowrap",
                   zIndex: 4,
                 }}>
              <div>Score: <span style={{ color: "var(--accent)" }}>{hovered.score}</span></div>
              <div className="dim small">{hovered.recorded_at}</div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
