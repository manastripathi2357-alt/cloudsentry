import type { Audit } from "../types";
import { Icon, Spinner } from "./icons";
import { plural, reportState, usd } from "./ui";

const TONE = {
  fail: { card: "border-red-200 bg-red-50", icon: "text-[#991b1b]", name: "alert" },
  warn: { card: "border-amber-200 bg-amber-50", icon: "text-[#b45309]", name: "alert" },
  pass: { card: "border-emerald-200 bg-emerald-50", icon: "text-[#15803d]", name: "shieldCheck" },
} as const;

interface Props {
  audit: Audit;
  onDownload: (kind: "json" | "markdown") => void;
  downloading: string | null;
}

export default function AuditSummary({ audit, onDownload, downloading }: Props) {
  const tone = TONE[reportState(audit.risk_score, audit.total_findings)];
  const dl = (kind: "json" | "markdown", label: string) => (
    <button
      type="button"
      onClick={() => onDownload(kind)}
      disabled={!audit.reports || downloading !== null}
      className="inline-flex items-center gap-2 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-2 text-sm font-semibold text-brand shadow-sm transition-colors hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-60"
    >
      {downloading === kind ? <Spinner /> : <Icon name="download" className="h-4 w-4" />}
      {label}
    </button>
  );

  return (
    <div className={`rounded-lg border p-4 shadow-sm ${tone.card}`}>
      <div className="flex items-start gap-3">
        <Icon name={tone.name} className={`mt-0.5 h-6 w-6 ${tone.icon}`} />
        <div>
          <p role="status" className="text-base font-semibold leading-6 tabular-nums text-slate-900">
            Audit Report: Grade {audit.grade} ({audit.risk_score}/100) • {plural(audit.total_findings, "Issue")} Found • Est.{" "}
            {usd(audit.cost.total_monthly_usd)}/mo
          </p>
          <p className="mt-1 text-sm text-slate-600">
            {plural(audit.input.resource_count, "resource")} checked against {audit.rules_evaluated} rules on{" "}
            {new Date(audit.created_at).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}
          </p>
        </div>
      </div>
      <div className="mt-4 flex flex-wrap gap-3">
        {dl("json", "Download JSON Report")}
        {dl("markdown", "Download Markdown Report")}
      </div>
    </div>
  );
}
