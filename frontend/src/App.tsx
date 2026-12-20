import { useCallback, useEffect, useMemo, useState, type KeyboardEvent } from "react";
import { ApiError, getAudit, getHealth, runAudit } from "./api";
import AppHeader from "./components/AppHeader";
import AuditSummary from "./components/AuditSummary";
import CodeEditor from "./components/CodeEditor";
import CostBreakdownChart from "./components/CostBreakdownChart";
import ExecutiveSummary from "./components/ExecutiveSummary";
import FindingsPanel from "./components/FindingsPanel";
import HistoryDrawer from "./components/HistoryDrawer";
import { Icon, Spinner, type IconName } from "./components/icons";
import PolicyDiffViewer from "./components/PolicyDiffViewer";
import TemplateCards from "./components/TemplateCards";
import { gutterMarks, plural } from "./components/ui";
import { PRESETS, type Preset } from "./data/presets";
import type { Audit, Health } from "./types";

type Tab = "findings" | "diff" | "cost" | "summary";

export default function App() {
  const [text, setText] = useState(PRESETS[0].body);
  const [preset, setPreset] = useState<string | null>(PRESETS[0].id);
  const [audit, setAudit] = useState<Audit | null>(null);
  // The text the report was made from; null for reports opened from history (templates are never stored).
  const [auditedText, setAuditedText] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("findings");
  const [historyOpen, setHistoryOpen] = useState(false);
  const [health, setHealth] = useState<Health | null | "down">(null);
  const [downloading, setDownloading] = useState<string | null>(null);
  const [jump, setJump] = useState<{ line: number; n: number } | null>(null);

  useEffect(() => {
    getHealth().then(setHealth).catch(() => setHealth("down"));
  }, []);

  const lines = useMemo(() => text.split("\n"), [text]);
  const hasSource = audit !== null && auditedText !== null;
  const marks = useMemo(() => gutterMarks(lines, hasSource ? audit.findings : []), [lines, audit, hasSource]);

  const load = useCallback(async (fetchAudit: () => Promise<Audit>, source: string | null) => {
    setLoading(true);
    setError(null);
    try {
      setAudit(await fetchAudit());
      setAuditedText(source);
      setTab("findings");
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Something went wrong. Please try again.");
    } finally {
      setLoading(false);
    }
  }, []);

  const run = () => {
    if (!text.trim() || loading) return;
    // In the single-column layout the report sits below the editor, so bring it into view.
    if (!window.matchMedia("(min-width: 64rem)").matches) document.getElementById("report")?.scrollIntoView();
    void load(() => runAudit(text), text);
  };

  const pick = (p: Preset) => {
    setPreset(p.id);
    setText(p.body);
    if (p.body !== auditedText) setAudit(null);
    setError(null);
  };

  // Presigned links expire after 15 minutes, so fetch fresh ones on every click.
  const download = async (kind: "json" | "markdown") => {
    if (!audit) return;
    setDownloading(kind);
    setError(null);
    try {
      const fresh = await getAudit(audit.audit_id);
      const url = kind === "json" ? fresh.reports?.json_url : fresh.reports?.markdown_url;
      if (url) window.location.assign(url);
      else setError("This report is no longer available to download.");
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "The download failed. Please try again.");
    } finally {
      setDownloading(null);
    }
  };

  const tabs: { id: Tab; label: string; icon: IconName }[] = audit
    ? [
        { id: "findings", label: `Findings (${audit.total_findings})`, icon: "search" },
        { id: "diff", label: `Policy Diff (${audit.ai.policy_rewrites.length})`, icon: "swap" },
        { id: "cost", label: "Cost Breakdown", icon: "chart" },
        { id: "summary", label: "Executive Summary", icon: "file" },
      ]
    : [];

  const onTabKey = (e: KeyboardEvent) => {
    const step = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    if (!step) return;
    e.preventDefault();
    const next = tabs[(tabs.findIndex((t) => t.id === tab) + step + tabs.length) % tabs.length].id;
    setTab(next);
    document.getElementById(`tab-${next}`)?.focus();
  };

  return (
    <div className="min-h-dvh">
      <AppHeader health={health} onHistory={() => setHistoryOpen(true)} />
      <TemplateCards active={preset} onPick={pick} />

      <main className="grid grid-cols-1 items-start gap-6 px-4 py-6 sm:px-6 lg:grid-cols-2">
        <div className="min-w-0 lg:sticky lg:top-4">
          <CodeEditor
            value={text}
            onChange={(v) => {
              setText(v);
              setPreset(null);
            }}
            onRun={run}
            loading={loading}
            marks={marks}
            jump={jump}
          />
        </div>

        <section id="report" aria-labelledby="report-heading" aria-busy={loading} className="flex min-w-0 flex-col gap-4">
          <h2 id="report-heading" className="sr-only">
            Security Audit Report
          </h2>

          {error && (
            <p role="alert" className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm font-medium text-[#991b1b]">
              {error}
            </p>
          )}

          {!audit && (
            <div className="flex min-h-80 flex-col items-center justify-center gap-3 rounded-lg border border-slate-200 bg-white p-6 text-center shadow-sm">
              {loading ? <Spinner className="h-8 w-8 text-brand" /> : <Icon name="shield" className="h-10 w-10 text-brand" />}
              <p className="text-base font-semibold text-slate-900">{loading ? "Checking your template…" : "Your audit report will appear here"}</p>
              <p className="max-w-sm text-sm leading-6 text-slate-600">
                {loading
                  ? "This usually takes a few seconds."
                  : "Press Run Security Audit to check this template for risky permissions, public exposure and unexpected costs."}
              </p>
            </div>
          )}

          {audit && (
            <>
              <AuditSummary audit={audit} onDownload={download} downloading={downloading} />

              {auditedText === null ? (
                <p className="rounded-lg border border-slate-200 bg-white p-4 text-sm leading-6 text-slate-600">
                  This is a saved report. CloudSentry doesn't store templates, so the code in the editor may be different.
                </p>
              ) : (
                text !== auditedText && (
                  <p className="rounded-lg border border-[#fde68a] bg-[#fef3c7] p-4 text-sm leading-6 text-slate-900">
                    The code has changed since this report. Run the audit again to update it.
                  </p>
                )
              )}

              {audit.warnings.length > 0 && (
                <details className="rounded-lg border border-slate-200 bg-white p-4 text-sm leading-6 text-slate-600">
                  <summary className="cursor-pointer font-medium text-slate-900">
                    {plural(audit.warnings.length, "note")} about reading this input
                  </summary>
                  <ul className="mt-2 list-disc space-y-1 pl-5">
                    {audit.warnings.map((w, i) => (
                      <li key={i}>{w.message}</li>
                    ))}
                  </ul>
                </details>
              )}

              <div className={`rounded-lg border border-slate-200 bg-white shadow-sm transition-opacity ${loading ? "opacity-60" : ""}`}>
                <div role="tablist" aria-label="Report sections" onKeyDown={onTabKey} className="flex flex-wrap border-b border-slate-200 px-2">
                  {tabs.map((t) => {
                    const on = tab === t.id;
                    return (
                      <button
                        key={t.id}
                        id={`tab-${t.id}`}
                        role="tab"
                        type="button"
                        aria-selected={on}
                        aria-controls="report-panel"
                        tabIndex={on ? 0 : -1}
                        onClick={() => setTab(t.id)}
                        className={`-mb-px inline-flex items-center gap-2 whitespace-nowrap border-b-2 px-3 py-3 text-sm transition-colors ${
                          on ? "border-brand font-bold text-brand" : "border-transparent font-medium text-slate-600 hover:text-slate-900"
                        }`}
                      >
                        <Icon name={t.icon} className="h-4 w-4" />
                        {t.label}
                      </button>
                    );
                  })}
                </div>
                <div id="report-panel" role="tabpanel" aria-labelledby={`tab-${tab}`} key={audit.audit_id} className="p-4 sm:p-6">
                  {tab === "findings" && (
                    <FindingsPanel
                      findings={audit.findings}
                      rulesEvaluated={audit.rules_evaluated}
                      lines={hasSource ? lines : null}
                      onJump={(line) => setJump({ line, n: Date.now() })}
                    />
                  )}
                  {tab === "diff" && <PolicyDiffViewer rewrites={audit.ai.policy_rewrites} />}
                  {tab === "cost" && <CostBreakdownChart cost={audit.cost} />}
                  {tab === "summary" && <ExecutiveSummary audit={audit} />}
                </div>
              </div>
            </>
          )}
        </section>
      </main>

      {historyOpen && (
        <HistoryDrawer
          onClose={() => setHistoryOpen(false)}
          onSelect={(id) => {
            setHistoryOpen(false);
            void load(() => getAudit(id), null);
          }}
        />
      )}
    </div>
  );
}
