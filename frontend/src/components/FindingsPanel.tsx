import { useState } from "react";
import type { Finding, Pillar, Severity } from "../types";
import { Icon } from "./icons";
import { findResourceLine, headline, SEV_LABEL, SEVERITIES, SeverityBadge } from "./ui";

const PILLARS: Pillar[] = ["Security", "Cost Optimization", "Reliability"];

interface Props {
  findings: Finding[];
  rulesEvaluated: number;
  /** Editor text, or null when the report's original template is not in the editor. */
  lines: string[] | null;
  onJump: (line: number) => void;
}

export default function FindingsPanel({ findings, rulesEvaluated, lines, onJump }: Props) {
  const [sev, setSev] = useState<Severity | "ALL">("ALL");
  const [pillar, setPillar] = useState<Pillar | "ALL">("ALL");
  const [open, setOpen] = useState<Set<number>>(() => new Set([0]));

  if (!findings.length) {
    return (
      <div className="flex items-start gap-4 rounded-lg border border-[#bbf7d0] bg-[#dcfce7] p-6">
        <Icon name="shieldCheck" className="h-8 w-8 text-[#15803d]" />
        <div>
          <p className="text-base font-semibold text-slate-900">All {rulesEvaluated} checks passed</p>
          <p className="mt-1 text-sm leading-6 text-slate-700">We found no IAM, network, storage or cost issues in this template.</p>
        </div>
      </div>
    );
  }

  const rows = findings
    .map((f, i) => ({ f, i }))
    .filter(({ f }) => (sev === "ALL" || f.severity === sev) && (pillar === "ALL" || f.pillar === pillar));

  const toggle = (i: number) =>
    setOpen((s) => {
      const n = new Set(s);
      if (!n.delete(i)) n.add(i);
      return n;
    });

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <div role="group" aria-label="Filter by severity" className="flex flex-wrap gap-2">
          {(["ALL", ...SEVERITIES] as const).map((s) => {
            const n = s === "ALL" ? findings.length : findings.filter((f) => f.severity === s).length;
            const on = sev === s;
            return (
              <button
                key={s}
                type="button"
                aria-pressed={on}
                onClick={() => setSev(s)}
                className={`rounded-md border px-3 py-1.5 text-sm font-medium transition-colors ${
                  on ? "border-brand bg-brand text-white" : "border-slate-300 bg-white text-slate-700 hover:bg-slate-100"
                }`}
              >
                {s === "ALL" ? "All" : SEV_LABEL[s]} <span className="tabular-nums">({n})</span>
              </button>
            );
          })}
        </div>
        <select
          value={pillar}
          onChange={(e) => setPillar(e.target.value as Pillar | "ALL")}
          aria-label="Filter by pillar"
          className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-700"
        >
          <option value="ALL">All pillars</option>
          {PILLARS.map((p) => (
            <option key={p}>{p}</option>
          ))}
        </select>
      </div>

      {!rows.length && <p className="py-4 text-sm text-slate-600">No findings match these filters.</p>}

      <ul className="flex flex-col gap-3">
        {rows.map(({ f, i }) => {
          const isOpen = open.has(i);
          const line = lines && findResourceLine(lines, f.resource_name);
          return (
            <li key={i} className="rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
              <div className="flex items-center gap-2">
                <SeverityBadge severity={f.severity} />
                <span className="text-sm font-medium text-slate-600">{f.rule_id}</span>
                <span className="text-sm text-slate-600">• {f.pillar}</span>
              </div>
              <h3 className="mt-2 text-base font-semibold leading-6 text-slate-900">{headline(f)}</h3>
              <p className="mt-1 text-sm leading-6 text-slate-600 [overflow-wrap:anywhere]">
                {line && (
                  <>
                    <button
                      type="button"
                      onClick={() => onJump(line)}
                      title="Show this line in the editor"
                      className="font-medium text-brand underline underline-offset-2 hover:text-brand-hover"
                    >
                      Line {line}
                    </button>{" "}
                    •{" "}
                  </>
                )}
                Affected Resource: {f.resource_name} ({f.resource_type})
              </p>
              <button
                type="button"
                aria-expanded={isOpen}
                onClick={() => toggle(i)}
                className="mt-2 inline-flex items-center gap-1 py-1 text-sm font-medium text-brand hover:text-brand-hover"
              >
                {isOpen ? "Hide details" : "Show details"}
                <span className="sr-only"> for {headline(f)}</span>
                <Icon name="chevron" className={`h-4 w-4 transition-transform ${isOpen ? "rotate-180" : ""}`} />
              </button>
              {isOpen && (
                <dl className="mt-2 flex flex-col gap-3 rounded-md bg-slate-50 p-4 text-sm leading-6">
                  <div>
                    <dt className="font-semibold text-slate-900">Evidence</dt>
                    {f.evidence.split("; ").map((e) => (
                      <dd key={e} className="text-slate-700 [overflow-wrap:anywhere]">
                        {e}
                      </dd>
                    ))}
                  </div>
                  <div>
                    <dt className="font-semibold text-slate-900">Recommendation</dt>
                    <dd className="text-slate-700 [overflow-wrap:anywhere]">{f.remediation_summary}</dd>
                  </div>
                  <div>
                    <dt className="font-semibold text-slate-900">Effect on score</dt>
                    <dd className="text-slate-700">{f.score_deduction} points deducted</dd>
                  </div>
                </dl>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
