// Brutalist — main app shell.

const { useState, useEffect, useMemo, useRef, useCallback } = React;

const SEVERITY = {
  UNKNOWN:  { fg: "#9ca3af", glow: "#9ca3af44", bg: "#0a0a0a", label: "UNKNOWN" },
  SAFE:     { fg: "#4ade80", glow: "#4ade8044", bg: "#0a0a0a", label: "SAFE" },
  LOW:      { fg: "#60a5fa", glow: "#60a5fa44", bg: "#0a0a0a", label: "LOW" },
  MEDIUM:   { fg: "#fbbf24", glow: "#fbbf2444", bg: "#0a0a0a", label: "MEDIUM" },
  HIGH:     { fg: "#fb923c", glow: "#fb923c44", bg: "#0a0a0a", label: "HIGH" },
  CRITICAL: { fg: "#f43f5e", glow: "#f43f5e44", bg: "#0a0a0a", label: "CRITICAL" }
};

function sevOf(score) {
  return SEVERITY[window.RISK_TIER(score).tier];
}

// Severity of a whole record: UNKNOWN when nobody has a record of it.
function sevOfRecord(r, score) {
  return SEVERITY[window.RECORD_TIER(r, score).tier];
}

// ─────────── App root ───────────

// The indicator a deep link names: everything after "#ioc=" (so a URL
// indicator needs no escaping beyond "#"), percent-decoded. null for no
// link, an empty one, or one too long to be an indicator.
function deepLinkIoc() {
  const m = /^#ioc=(.+)$/.exec(window.location.hash || "");
  if (!m) return null;
  let value = m[1];
  try { value = decodeURIComponent(value); } catch (e) { /* not percent-encoded: as written */ }
  value = value.trim();
  return value && value.length <= 2048 ? value : null;
}

function App() {
  const [tab, setTab] = useState("enrich");
  const [helpOpen, setHelpOpen] = useState(false);
  const [defang, setDefang] = useState(false);
  const [density, setDensity] = useState("normal");
  const [llm, setLlm] = useState(false);
  // Is a local model server up? Until the answer is in, and when it is not,
  // the summary checkbox is not shown: it could only produce nothing.
  const [llmOk, setLlmOk] = useState(false);
  useEffect(() => {
    window.ssApi("GET", "/api/ui/sources")
      .then(r => { const ok = !!(r && r.llm && r.llm.available); setLlmOk(ok); if (!ok) setLlm(false); })
      .catch(() => {});
  }, []);
  const [sourcesOpen, setSourcesOpen] = useState(false);
  const [results, setResults] = useState([]);
  const [activeIocId, setActiveIocId] = useState(null);
  const [diffPair, setDiffPair] = useState([null, null]);
  const [enriching, setEnriching] = useState(false);
  // Pending IOC string for the in-flight enrich call. Drives the skeleton
  // card so the user sees instant feedback instead of the stale active row.
  const [pendingIoc, setPendingIoc] = useState(null);
  // {text, n}: text a deep link leaves in the input bar (n makes a repeat count).
  const [prefill, setPrefill] = useState(null);
  // Streaming progress meta: total source count from the SSE `meta` event so
  // the skeleton can render "landed/total" instead of an unbounded spinner.
  const [streamProgress, setStreamProgress] = useState(null);
  const [tweaksOpen, setTweaksOpen] = useState(false);
  const [accent, setAccent] = useState("ember");
  const [patterns, setPatterns] = useState(false);
  const [disabledSources, setDisabledSources] = useState(new Set());
  // How many entries the optional tabs (Watch, Cases, Lists) hold; null until
  // known. Starts from the last answer so the strip does not jump on load.
  const [tabCounts, setTabCounts] = useState(() => {
    try { return JSON.parse(localStorage.getItem("ss_tab_counts") || "null"); } catch (e) { return null; }
  });
  // Boot screen — show once per session.
  const [booted, setBooted] = useState(() => {
    try { return sessionStorage.getItem("ss_booted") === "1"; } catch (e) { return false; }
  });

  const activeIoc = results.find(r => r.id === activeIocId) || results[0];

  // Live ref into the latest `results` array so onEnrich's stream callbacks
  // (which close over the value at click time) can read fresh state when
  // checking for an existing record on re-enrich. Without this the callbacks
  // would see the stale snapshot from the click closure.
  const resultsRef = useRef(results);
  useEffect(() => { resultsRef.current = results; }, [results]);

  const accentMap = {
    ember: { hex: "#ff6b35" },
    mint:  { hex: "#3ddc97" },
    cyan:  { hex: "#22d3ee" }
  };
  const acc = accentMap[accent];

  useEffect(() => {
    document.documentElement.style.setProperty("--accent", acc.hex);
    document.documentElement.style.setProperty("--row-h", density === "dense" ? "26px" : "32px");
    document.documentElement.style.setProperty("--row-pad", density === "dense" ? "10px" : "14px");
    document.body.classList.toggle("patterns", patterns);
  }, [acc, density, patterns]);

  // Reset disabled sources when navigating to a different IOC
  useEffect(() => { setDisabledSources(new Set()); }, [activeIocId]);

  // Deep link: /ui#ioc=<value> opens that indicator from the local cache.
  // A link can be opened by anything (another program, a page in the
  // browser), so it only ever reads: an indicator that is not cached is
  // put in the input bar and waits there for the ENRICH button.
  // DEEP-LINK-START
  const openDeepLink = useCallback(() => {
    const value = deepLinkIoc();
    if (!value || !window.shadowscopeCached) return;
    const want = value.toLowerCase();
    const inStrip = resultsRef.current.find(r => r.ioc.toLowerCase() === want);
    if (inStrip) { setActiveIocId(inStrip.id); setTab("enrich"); return; }
    window.shadowscopeCached(value)
      .then(record => {
        setTab("enrich");
        if (record) {
          // already on the strip (the usual case right after load): leave its order alone
          setResults(prev => prev.some(r => r.id === record.id) ? prev : [record, ...prev.filter(r => r.ioc !== record.ioc)]);
          setActiveIocId(record.id);
          return;
        }
        setPrefill(p => ({ text: value, n: (p ? p.n : 0) + 1 }));
        const toast = document.createElement("div");
        toast.className = "pivot-toast";
        toast.textContent = "// not in the local cache: press ENRICH to look it up";
        document.body.appendChild(toast);
        setTimeout(() => toast.remove(), 4500);
      })
      .catch(err => {
        console.warn("[shadowscope] /api/ui/cached failed:", err.message);
      });
  }, []);
  // DEEP-LINK-END

  // Seed the recent strip from real cache on mount. Silent failure —
  // dashboard renders the empty-state prompt and waits for the user to
  // enrich something. We never fall back to demo fixtures here so the
  // UI always reflects actual workspace state. The deep link is read
  // once the strip is in, so its indicator ends up the open one.
  useEffect(() => {
    const seeded = !window.shadowscopeRecent ? Promise.resolve() : window.shadowscopeRecent(8)
      .then(rows => {
        if (!Array.isArray(rows) || rows.length === 0) return;
        setResults(rows);
        setActiveIocId(rows[0].id);
      })
      .catch(err => {
        console.warn("[shadowscope] /api/ui/recent failed:", err.message);
      });
    seeded.then(openDeepLink);
    window.addEventListener("hashchange", openDeepLink);
    return () => window.removeEventListener("hashchange", openDeepLink);
  }, []);

  // Clear just the recent strip (UI state). Does NOT touch the SQLite
  // cache — that lives behind the Cache tab's explicit wipe action.
  const clearRecentStrip = () => {
    setResults([]);
    setActiveIocId(null);
  };

  useEffect(() => {
    const handler = (e) => {
      if (e.data?.type === "__activate_edit_mode") setTweaksOpen(true);
      if (e.data?.type === "__deactivate_edit_mode") setTweaksOpen(false);
    };
    window.addEventListener("message", handler);
    window.parent.postMessage({ type: "__edit_mode_available" }, "*");
    return () => window.removeEventListener("message", handler);
  }, []);

  // Re-read the counts on load, on every tab switch and after any write the
  // page makes. If the read fails the counts become unknown and every tab
  // shows: better a tab too many than one that cannot be reached.
  useEffect(() => {
    let alive = true;
    const load = () => window.ssApi("GET", "/api/ui/tabs")
      .then(counts => {
        if (!alive) return;
        setTabCounts(counts);
        try { localStorage.setItem("ss_tab_counts", JSON.stringify(counts)); } catch (e) {}
      })
      .catch(() => { if (alive) setTabCounts(null); });
    load();
    window.addEventListener("ss-tabs-changed", load);
    return () => { alive = false; window.removeEventListener("ss-tabs-changed", load); };
  }, [tab]);

  // Pivot — drilling a chip (tag / malware family / registrar). First try
  // to jump to a record already on the strip; otherwise treat the value
  // as a new IOC and enrich it. The backend is the source of truth — we
  // no longer fall back to a demo corpus.
  const onPivot = (kind, value) => {
    const v = String(value).toLowerCase();
    const inStrip = results.find(r => r.id !== activeIocId && r.ioc.toLowerCase() === v);
    if (inStrip) {
      setActiveIocId(inStrip.id);
      setTab("enrich");
      return;
    }
    // Only enrich values that look like IOCs (ip/domain/url/hash/cve).
    // Free-form chips (tag/malware/registrar) have no enrichable form —
    // surface a toast so the click doesn't appear to do nothing.
    const looksEnrichable = /^([\w.-]+\.[a-z]{2,}|\d+\.\d+\.\d+\.\d+|[a-f0-9]{32,}|cve-\d{4}-\d+)$/i.test(value);
    if (looksEnrichable) {
      onEnrich(value);
      return;
    }
    const toast = document.createElement("div");
    toast.className = "pivot-toast";
    toast.textContent = `// "${kind}=${value}" not directly enrichable`;
    document.body.appendChild(toast);
    setTimeout(() => toast.remove(), 2200);
  };

  useEffect(() => {
    const onKey = (e) => {
      if (e.key === "g" && !e.metaKey && !e.ctrlKey && document.activeElement.tagName !== "TEXTAREA" && document.activeElement.tagName !== "INPUT") {
        const second = (e2) => {
          if (e2.key === "i" || e2.key === "b") setTab("indicators");   // "b" was Batch
          if (e2.key === "e") setTab("enrich");
          if (e2.key === "w") setTab("watch");
          if (e2.key === "c") setTab("cases");
          if (e2.key === "d") setTab("diff");
          if (e2.key === "k") setTab("cache");
          if (e2.key === "f") { e2.preventDefault(); setTab("indicators"); }   // was Search
          if (e2.key === "l") setTab("lists");
          if (e2.key === "s") setSourcesOpen(v => !v);
          window.removeEventListener("keydown", second);
        };
        window.addEventListener("keydown", second, { once: true });
      }
      if (e.key === "/" && document.activeElement.tagName !== "TEXTAREA") {
        e.preventDefault();
        document.getElementById("ioc-input")?.focus();
      }
      if (e.key === "?" && document.activeElement.tagName !== "TEXTAREA" && document.activeElement.tagName !== "INPUT") {
        e.preventDefault();
        setHelpOpen(v => !v);
      }
      if (e.key === "Escape") { setSourcesOpen(false); setHelpOpen(false); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // ``opts.deep`` asks the scarce sources too (the "ask them" button on a
  // result that lists sources not asked).
  const onEnrich = (text, opts) => {
    const value = text.trim();
    if (!value) return;
    const deep = !!(opts && opts.deep);
    setEnriching(true);
    setTab("enrich");

    // Streaming enrich. Falls back to blocking endpoint when LLM summary is
    // requested (Ollama call needs the full result).
    const useStream = !llm && typeof window.shadowscopeFetchStream === "function";

    // Re-enrich path: the user is enriching an IOC already in the strip.
    // Keep their current view rendered instead of replacing it with a
    // skeleton — once `final` lands we swap the record in place.
    const isReEnrich = resultsRef.current.some(r => r.ioc === value);

    // Track of the in-flight enrich. ``stubId`` identifies the skeleton
    // record we may insert; ``activeBeforeFinal`` is captured at enrich
    // start so the .then can detect whether the user pivoted to another
    // IOC mid-stream (in which case we leave them alone instead of yanking
    // them back to the result we just fetched).
    let stubId = null;
    let stubInserted = false;
    let timerFired = false;
    let pendingMeta = null;
    const activeBeforeFinal = activeIocId;

    const tryInsertStub = () => {
      if (stubInserted || isReEnrich || !pendingMeta) return;
      stubId = "stream-" + Math.random().toString(36).slice(2, 9);
      const stub = {
        id: stubId,
        ioc: value,
        type: pendingMeta.type || "unknown",
        modules: {},
        skipped: [],
        final_score: 0,
        streaming: true,
      };
      setResults(prev => [stub, ...prev.filter(r => r.ioc !== value)]);
      setActiveIocId(stubId);
      stubInserted = true;
    };

    // Defer the skeleton stub by 80 ms so cache hits (which usually
    // complete in under that) never paint the skeleton at all. For
    // anything slower the 80 ms is below the human-perceived "delay"
    // threshold, so we still feel instant. Re-enriches skip the stub
    // entirely — the existing record stays on-screen until the final
    // event replaces it.
    let stubTimer = null;
    if (!isReEnrich) {
      // ``pendingIoc`` drives the early skeleton render path for the
      // case where activeIoc points to a *different* IOC than what the
      // user just enriched. Setting it on the same timer as the stub
      // means we don't paint a skeleton for cache hits.
      stubTimer = setTimeout(() => {
        timerFired = true;
        setPendingIoc(value);
        tryInsertStub();
      }, 80);
    }

    const fetchPromise = useStream
      ? window.shadowscopeFetchStream(value, { defang, deep }, {
          onMeta: (m) => {
            pendingMeta = m;
            setStreamProgress({ pending: m.pending || null });
            if (isReEnrich) {
              // Re-enrich: point active at the existing record so any
              // pivot view stays consistent. No stub.
              const existing = resultsRef.current.find(r => r.ioc === value);
              if (existing) setActiveIocId(existing.id);
              return;
            }
            // Late meta (after timer fired) → insert stub now.
            if (timerFired) tryInsertStub();
          },
          onModule: (ev) => {
            if (!stubInserted) return;  // re-enrich path; skip partial
            setResults(prev => {
              const next = prev.slice();
              const i = next.findIndex(r => r.id === stubId);
              if (i < 0) return prev;
              next[i] = {
                ...next[i],
                modules: { ...next[i].modules, [ev.name]: ev.entry },
              };
              return next;
            });
          },
          onSkipped: (ev) => {
            if (!stubInserted) return;
            setResults(prev => {
              const next = prev.slice();
              const i = next.findIndex(r => r.id === stubId);
              if (i < 0) return prev;
              const skipped = next[i].skipped || [];
              if (skipped.includes(ev.name)) return prev;
              next[i] = { ...next[i], skipped: [...skipped, ev.name] };
              return next;
            });
          },
        })
      : window.shadowscopeFetch(value, { defang, summary: llm, deep });

    fetchPromise
      .then((record) => {
        setResults(prev => [
          record,
          ...prev.filter(r =>
            r.id !== record.id &&
            r.id !== stubId &&
            r.ioc !== record.ioc &&
            r.ioc !== value
          ),
        ]);
        // Activity-steal guard: only follow the new record if the user
        // is still on what we set when this enrich started (stub for new
        // IOC, or the existing record on re-enrich). If they pivoted to
        // an unrelated row mid-stream, leave them alone.
        setActiveIocId(curr => {
          if (curr === stubId) return record.id;
          if (curr === record.id) return record.id;  // re-enrich, deterministic id
          if (isReEnrich && curr === activeBeforeFinal) return record.id;
          return curr;
        });
      })
      .catch((err) => {
        if (stubId) {
          setResults(prev => prev.filter(r => r.id !== stubId));
        }
        console.warn("[shadowscope] /api/ui/enrich failed:", err.message);
        // Show a transient toast and leave the strip unchanged. Falling
        // back to fake records would hide real backend / auth problems.
        const toast = document.createElement("div");
        toast.className = "pivot-toast";
        toast.textContent = `// enrich failed: ${err.message.slice(0, 120)}`;
        document.body.appendChild(toast);
        setTimeout(() => toast.remove(), 3500);
      })
      .finally(() => {
        if (stubTimer) clearTimeout(stubTimer);
        setEnriching(false);
        setPendingIoc(null);
        setStreamProgress(null);
      });
  };

  const fmt = (s) => defang ? window.defangText(s) : s;

  return (
    <div className={`app ${density === "dense" ? "dense" : ""}`}>
      {!booted && <BootScreen onDone={() => { try { sessionStorage.setItem("ss_booted", "1"); } catch (e) {} setBooted(true); }} />}
      <PatternDefs />
      <TopBar tab={tab} setTab={setTab} tabCounts={tabCounts} setSourcesOpen={setSourcesOpen} setHelpOpen={setHelpOpen} />
      <InputBar onEnrich={onEnrich} defang={defang} setDefang={setDefang} llm={llm} setLlm={setLlm} llmOk={llmOk} enriching={enriching} prefill={prefill} />

      <main className="main">
        {tab === "enrich" && <EnrichView ioc={activeIoc} fmt={fmt} llm={llm} results={results} setResults={setResults} setActiveIocId={setActiveIocId} disabledSources={disabledSources} setDisabledSources={setDisabledSources} onPivot={onPivot} onEnrich={onEnrich} enriching={enriching} clearRecentStrip={clearRecentStrip} pendingIoc={pendingIoc} streamProgress={streamProgress} />}
        {tab === "indicators" && <IndicatorsView results={results} setResults={setResults} setActiveIocId={setActiveIocId} setTab={setTab} onEnrich={onEnrich} fmt={fmt} />}
        {tab === "watch"  && <WatchView fmt={fmt} />}
        {tab === "cases"  && <CasesView results={results} fmt={fmt} setActiveIocId={setActiveIocId} setTab={setTab} />}
        {tab === "diff"   && <DiffView results={results} diffPair={diffPair} setDiffPair={setDiffPair} fmt={fmt} />}
        {tab === "cache"  && <CacheView />}
        {tab === "lists"  && <ListsView fmt={fmt} />}
      </main>

      <StatusBar results={results} />

      {sourcesOpen && <SourcesDrawer onClose={() => setSourcesOpen(false)} />}
      {helpOpen && <HelpOverlay onClose={() => setHelpOpen(false)} />}
      {tweaksOpen && <Tweaks accent={accent} setAccent={setAccent} density={density} setDensity={setDensity} patterns={patterns} setPatterns={setPatterns} onClose={() => { setTweaksOpen(false); window.parent.postMessage({ type: "__edit_mode_dismissed" }, "*"); }} />}
    </div>
  );
}

// Live source-status badge — fetches /api/ui/sources once on mount and
// renders the real count (e.g. "SOURCES 10/22 keyed · 12 anon").
function SourcesBadge({ onClick }) {
  const [stats, setStats] = useState(null);
  useEffect(() => {
    const h = {};
    try {
      const tok = sessionStorage.getItem("ss_api_token");
      if (tok) h["Authorization"] = "Bearer " + tok;
    } catch (e) {}
    fetch("/api/ui/sources", { headers: h })
      .then(r => r.ok ? r.json() : null)
      .then(j => j && setStats(j))
      .catch(() => {});
  }, []);
  if (!stats) {
    return (
      <button className="src-btn" onClick={onClick}>
        <span className="src-dot ok" />
        <span>SOURCES …</span>
      </button>
    );
  }
  const operational = stats.ok + (stats.local || 0);
  const missing = stats.no_key || 0;
  return (
    <button className="src-btn" onClick={onClick} title="open sources drawer">
      <span className={`src-dot ${missing > 0 ? "deg" : "ok"}`} />
      <span>SOURCES <b>{operational}</b>/<span className="dim">{stats.total}</span></span>
    </button>
  );
}


// ─────────── Top Bar / tabs ───────────

function HelpOverlay({ onClose }) {
  React.useEffect(() => {
    const onKey = (e) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div className="help-overlay" onClick={onClose}>
      <div className="help-card" onClick={(e) => e.stopPropagation()}>
        <div className="help-head">
          <span className="help-title">KEYBOARD · SHORTCUTS</span>
          <button className="help-close" onClick={onClose}>ESC</button>
        </div>
        <div className="help-body">
          <div className="help-section">
            <div className="help-section-title">navigate</div>
            {[
              [["g", "e"], "jump to enrich"],
              [["g", "i"], "jump to indicators (search, add a list)"],
              [["g", "w"], "jump to watch"],
              [["g", "c"], "jump to cases"],
              [["g", "d"], "jump to diff"],
            ].map(([keys, desc]) => (
              <div className="help-row" key={desc}>
                <span className="help-keys">
                  <span className="help-kbd">{keys[0]}</span>
                  <span className="help-then">then</span>
                  <span className="help-kbd">{keys[1]}</span>
                </span>
                <span className="help-desc">{desc}</span>
              </div>
            ))}
          </div>
          <div className="help-section">
            <div className="help-section-title">input</div>
            <div className="help-row">
              <span className="help-keys"><span className="help-kbd">/</span></span>
              <span className="help-desc">focus the IOC input</span>
            </div>
            <div className="help-row">
              <span className="help-keys"><span className="help-kbd">⏎</span></span>
              <span className="help-desc">submit · enrich the current IOC</span>
            </div>
            <div className="help-row">
              <span className="help-keys"><span className="help-kbd">⇧</span><span className="help-then">+</span><span className="help-kbd">⏎</span></span>
              <span className="help-desc">newline (multi-line paste)</span>
            </div>
          </div>
          <div className="help-section">
            <div className="help-section-title">panels</div>
            <div className="help-row">
              <span className="help-keys"><span className="help-kbd">g</span><span className="help-then">then</span><span className="help-kbd">s</span></span>
              <span className="help-desc">toggle sources drawer</span>
            </div>
            <div className="help-row">
              <span className="help-keys"><span className="help-kbd">?</span></span>
              <span className="help-desc">toggle this overlay</span>
            </div>
            <div className="help-row">
              <span className="help-keys"><span className="help-kbd">esc</span></span>
              <span className="help-desc">close any open overlay</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

// Tabs that only matter once something is in them. While one is empty it is
// left out of the strip and listed under "+ MORE" instead; the open tab is
// always shown, and the shortcuts (g w / g c / g l) keep working.
const OPTIONAL_TABS = ["watch", "cases", "lists"];

function TopBar({ tab, setTab, tabCounts, setSourcesOpen, setHelpOpen }) {
  const [moreOpen, setMoreOpen] = useState(false);
  useEffect(() => { setMoreOpen(false); }, [tab]);
  const tabs = [
    { id: "enrich", label: "ENRICH", kbd: "g e",
      help: "Single-IOC enrichment. Paste an IP / domain / URL / hash / CVE / ASN — every source queries in parallel and aggregates into the composite score." },
    { id: "indicators", label: "INDICATORS", kbd: "g i",
      help: "Every indicator stored locally in one table: search (notes, verdicts, cases, tags, families, any text a source returned), filter, see what changed, add a list or import a file. No API calls until you add or open one." },
    { id: "watch",  label: "WATCH",  kbd: "g w",
      help: "Your watchlist: indicators to re-check, with the score change that should raise an alert. CHECK NOW fetches each one fresh." },
    { id: "cases",  label: "CASES",  kbd: "g c",
      help: "Investigation cases: group indicators by campaign or incident. Assign one from an indicator's ANALYST section, or create an empty case here." },
    { id: "lists",  label: "LISTS",  kbd: "g l",
      help: "Your own blocklist and allowlist: exact indicators, CIDR ranges, domains with their subdomains. Blocked = scores 100; allowed = no lookups, scores 0." },
    { id: "diff",   label: "DIFF",   kbd: "g d",
      help: "Side-by-side compare two IOCs' per-source scores. Spots shared infrastructure across a campaign." },
    { id: "cache",  label: "CACHE",  kbd: "g k",
      help: "Inspect, prune, or wipe the SQLite enrichment cache. Mirrors `shadowscope cache stats|prune|clear`." },
  ];
  const isHidden = (t) => OPTIONAL_TABS.includes(t.id) && t.id !== tab && !!tabCounts && tabCounts[t.id] === 0;
  const hidden = tabs.filter(isHidden);
  const shown = tabs.filter(t => !isHidden(t));
  return (
    <header className="topbar">
      <div className="brand">
        <BrandMark size={28} />
        <div className="brand-text">
          <div className="brand-row1">
            <span className="brand-name">SHADOWSCOPE</span>
            <span className="brand-ver">{"v" + (window.SHADOWSCOPE_VERSION || "dev")}</span>
          </div>
          <span className="brand-tag">// indicator of compromise · enrichment</span>
        </div>
      </div>
      <nav className="tabs">
        {shown.map(t => (
          <button
            key={t.id}
            className={`tab ${tab === t.id ? "on" : ""}`}
            onClick={() => setTab(t.id)}
            title={t.help}
          >
            <span className="tab-label">{t.label}</span>
            <span className="tab-kbd">{t.kbd}</span>
          </button>
        ))}
        {hidden.length > 0 && (
          <div className="tab-more">
            <button type="button" className="tab" aria-expanded={moreOpen} onClick={() => setMoreOpen(v => !v)}
                    title={"Empty for now: " + hidden.map(t => t.label).join(", ") + ". Each shows up here once something is in it."}>
              <span className="tab-label">+ MORE</span>
            </button>
            {moreOpen && (
              <div className="tab-more-menu">
                {hidden.map(t => (
                  <button type="button" key={t.id} className="tab-more-item" title={t.help} onClick={() => setTab(t.id)}>
                    <span className="tab-label">{t.label}</span>
                    <span className="dim">empty · {t.kbd}</span>
                  </button>
                ))}
              </div>
            )}
          </div>
        )}
      </nav>
      <div className="topbar-right">
        <ClockLive />
        <SourcesBadge onClick={() => setSourcesOpen(true)} />
        <button className="help-btn" title="keyboard shortcuts (?)" onClick={() => setHelpOpen(v => !v)}>?</button>
      </div>
    </header>
  );
}

// Brand mark — sniper scope viewfinder with the ◢◤ reticle target inside.
function BrandMark({ size = 24 }) {
  return (
    <svg className="brand-mark" width={size} height={size} viewBox="0 0 28 28" fill="none" aria-hidden="true">
      {/* Outer scope ring (cropped by corners) */}
      <circle cx="14" cy="14" r="10.5" stroke="currentColor" strokeWidth="0.8" strokeOpacity="0.35" fill="none" />
      {/* Corner viewfinder brackets */}
      <path d="M 2 8 L 2 2 L 8 2"   stroke="currentColor" strokeWidth="2" />
      <path d="M 26 8 L 26 2 L 20 2" stroke="currentColor" strokeWidth="2" />
      <path d="M 2 20 L 2 26 L 8 26" stroke="currentColor" strokeWidth="2" />
      <path d="M 26 20 L 26 26 L 20 26" stroke="currentColor" strokeWidth="2" />
      {/* Crosshair edge ticks */}
      <rect x="13.5" y="6"  width="1" height="3" fill="currentColor" />
      <rect x="13.5" y="19" width="1" height="3" fill="currentColor" />
      <rect x="6"  y="13.5" width="3" height="1" fill="currentColor" />
      <rect x="19" y="13.5" width="3" height="1" fill="currentColor" />
      {/* ◢◤ reticle target — original mark, now the scope's center */}
      <polygon points="9,9 14,9 9,14" fill="var(--accent)" />
      <polygon points="19,19 14,19 19,14" fill="var(--accent)" />
      <rect x="13.5" y="13.5" width="1" height="1" fill="currentColor" />
    </svg>
  );
}

function ClockLive() {
  const [now, setNow] = useState(new Date());
  useEffect(() => { const t = setInterval(() => setNow(new Date()), 1000); return () => clearInterval(t); }, []);
  const z = now.toISOString().slice(11, 19);
  return <span className="clock"><span className="dim">UTC</span> {z}</span>;
}

// ─────────── Input Bar ───────────

function InputBar({ onEnrich, defang, setDefang, llm, setLlm, llmOk, enriching, prefill }) {
  const [value, setValue] = useState("");
  const taRef = useRef(null);
  const submit = () => { onEnrich(value); };
  // A deep link to an indicator that is not cached leaves it here, unsent.
  useEffect(() => {
    if (!prefill) return;
    setValue(prefill.text);
    if (taRef.current) taRef.current.focus();
  }, [prefill]);

  // ── Hash a file locally ────────────────────────────────────────────────
  // The file is read and hashed inside this browser tab (WebCrypto). Only
  // the resulting SHA-256 is sent anywhere — the same lookup as typing it.
  const FILE_MAX = 1024 * 1024 * 1024;
  const [fileInfo, setFileInfo] = useState(null);   // {name, size, sha256, sha1, ms} | {error} | {busy, name}
  const fileRef = useRef(null);
  const hex = (buf) => Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
  const human = (n) => n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : n < 1073741824 ? (n / 1048576).toFixed(1) + " MB" : (n / 1073741824).toFixed(2) + " GB";
  const hashFile = async (file) => {
    if (!file) return;
    if (!(window.crypto && window.crypto.subtle)) { setFileInfo({ error: "this browser page cannot hash files (needs http://127.0.0.1 or https)" }); return; }
    if (file.size > FILE_MAX) { setFileInfo({ error: `${file.name} is ${human(file.size)} — the limit for in-browser hashing is 1 GB. Hash it with: certutil -hashfile <file> SHA256` }); return; }
    setFileInfo({ busy: true, name: file.name });
    const t0 = performance.now();
    try {
      const buf = await file.arrayBuffer();
      const [h256, h1] = await Promise.all([crypto.subtle.digest("SHA-256", buf), crypto.subtle.digest("SHA-1", buf)]);
      const sha256 = hex(h256);
      setFileInfo({ name: file.name, size: file.size, sha256, sha1: hex(h1), ms: Math.round(performance.now() - t0) });
      setValue(sha256);
      onEnrich(sha256);
    } catch (e) {
      setFileInfo({ error: "could not read " + file.name + ": " + String(e && e.message || e) });
    }
  };
  const saveFileNote = () => {
    const body = `file: ${fileInfo.name} (${fileInfo.size} bytes) · sha1 ${fileInfo.sha1}`;
    window.ssApi("POST", "/api/ui/notes", { ioc: fileInfo.sha256, body })
      .then(() => setFileInfo(f => ({ ...f, noted: true, noteErr: null })))
      .catch(e => setFileInfo(f => ({ ...f, noteErr: String(e.message || e) })));
  };

  return (
    <React.Fragment>
    <div className="inputbar"
         onDragOver={(e) => { if (e.dataTransfer && Array.from(e.dataTransfer.types || []).includes("Files")) e.preventDefault(); }}
         onDrop={(e) => { const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]; if (f) { e.preventDefault(); hashFile(f); } }}>
      <div className="prompt">▌</div>
      <textarea
        id="ioc-input"
        ref={taRef}
        rows={1}
        value={value}
        placeholder="paste IOC — ip · domain · url · sha256 · cve · email · asn — or a free-text blob"
        onChange={(e) => setValue(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); submit(); }
        }}
      />
      <div className="inputbar-controls">
        <label className="chk"><input type="checkbox" checked={defang} onChange={(e) => setDefang(e.target.checked)} /><span>defang</span></label>
        {llmOk && <label className="chk" title="Adds a short summary written by the local model (Ollama). One indicator at a time, no live progress."><input type="checkbox" checked={llm} onChange={(e) => setLlm(e.target.checked)} /><span>LLM verdict</span></label>}
        <input ref={fileRef} type="file" style={{ display: "none" }} onChange={(e) => { hashFile(e.target.files && e.target.files[0]); e.target.value = ""; }} />
        <button className="btn-outline" onClick={() => fileRef.current && fileRef.current.click()} disabled={enriching || (fileInfo && fileInfo.busy)}
                title="Pick a file (or drop one on this bar). It is hashed inside the browser and never uploaded — only its SHA-256 is looked up.">
          HASH FILE
        </button>
        <button className={`enrich-btn ${enriching ? "busy" : ""}`} onClick={submit} disabled={enriching}>
          {enriching ? <><span className="spin" /> ENRICHING…</> : <>ENRICH <span className="dim">⏎</span></>}
        </button>
      </div>
    </div>
    {fileInfo && (
      <div className="small" role="status" style={{ display: "flex", gap: 10, alignItems: "baseline", flexWrap: "wrap", padding: "6px 14px", borderBottom: "1px solid var(--line)", background: "var(--bg-2)", fontFamily: "var(--mono)" }}>
        {fileInfo.error && <span style={{ color: "var(--bad,#ff7474)" }}>// {fileInfo.error}</span>}
        {fileInfo.busy && <span>hashing {fileInfo.name} locally…</span>}
        {fileInfo.sha256 && (
          <React.Fragment>
            <span><b>{fileInfo.name}</b> · {human(fileInfo.size)} · hashed here in {fileInfo.ms} ms · <span style={{ color: "var(--safe)" }}>file not uploaded</span></span>
            <span className="dim">sha256</span><Copyable text={fileInfo.sha256}><code>{fileInfo.sha256}</code></Copyable>
            <span className="dim">sha1</span><Copyable text={fileInfo.sha1}><code>{fileInfo.sha1}</code></Copyable>
            {fileInfo.noted
              ? <span className="dim">file name saved as a note</span>
              : <button className="pill" disabled={enriching} onClick={saveFileNote} title="Attach the file name and size to this hash as a note (stored locally)">save file name as note</button>}
            {fileInfo.noteErr && <span style={{ color: "var(--med)" }}>// {fileInfo.noteErr}</span>}
          </React.Fragment>
        )}
        <button className="pill" style={{ marginLeft: "auto" }} onClick={() => setFileInfo(null)}>×</button>
      </div>
    )}
    </React.Fragment>
  );
}

// ─────────── Status Bar (bottom) ───────────

function StatusBar({ results }) {
  const critical = results.filter(r => r.final_score >= 80).length;
  const high = results.filter(r => r.final_score >= 60 && r.final_score < 80).length;
  return (
    <footer className="statusbar">
      <span className="sb-cell"><span className="sb-key">READY</span> <span className="dim">awaiting input · press /</span></span>
      <span className="sb-cell"><span className="sb-key">ENRICHED</span> {results.length}</span>
      <span className="sb-cell"><span className="sb-key" style={{color: "#f43f5e"}}>CRIT</span> {critical}</span>
      <span className="sb-cell"><span className="sb-key" style={{color: "#fb923c"}}>HIGH</span> {high}</span>
      <span className="sb-cell is-redundant"><span className="sb-key">SOURCES</span> 18 ok · 1 deg · 2 ✕</span>
      <span className="sb-cell right">by <b className="sb-credit">Raizer1996</b></span>
    </footer>
  );
}

const root = ReactDOM.createRoot(document.getElementById("root"));
root.render(<App />);
