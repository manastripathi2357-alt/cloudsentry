import { useState } from "react";
import type { Audit, Finding, Severity } from "../types";
import { Icon } from "./icons";

export const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
export const SEV_LABEL: Record<Severity, string> = { CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", LOW: "Low" };

/** Severity colors always appear together with the severity word. */
export const SEV_BADGE: Record<Severity, string> = {
  CRITICAL: "border-[#fecaca] bg-[#fee2e2] text-[#991b1b]",
  HIGH: "border-[#fed7aa] bg-[#ffedd5] text-[#c2410c]",
  MEDIUM: "border-[#fde68a] bg-[#fef3c7] text-[#b45309]",
  LOW: "border-[#bae6fd] bg-[#e0f2fe] text-[#0369a1]",
};

export type ReportState = "pass" | "warn" | "fail";

export function reportState(score: number, findings: number): ReportState {
  if (score < 80) return "fail";
  return findings === 0 ? "pass" : "warn";
}

export const usd = (n: number | null | undefined) =>
  n == null ? "Not priced" : `$${n.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;

export const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

export const joinList = (parts: string[]) =>
  parts.length < 2 ? (parts[0] ?? "") : `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;

export const SECONDARY_BTN =
  "inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-700 shadow-sm transition-colors hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-60";

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`rounded-md border px-2 py-0.5 text-xs font-semibold ${SEV_BADGE[severity]}`}>{severity}</span>;
}

export function CopyButton({ text, label }: { text: string; label: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setState("copied");
    } catch {
      setState("failed");
    }
    setTimeout(() => setState("idle"), 1800);
  };
  return (
    <button type="button" onClick={copy} className={SECONDARY_BTN}>
      <Icon name={state === "copied" ? "check" : "copy"} className="h-4 w-4" />
      <span aria-live="polite">{state === "copied" ? "Copied" : state === "failed" ? "Copy failed" : label}</span>
    </button>
  );
}

/** Plain-English headline for a finding. Specifics are added only when the engine's evidence contains them. */
export function headline(f: Finding): string {
  const ev = f.evidence;
  switch (f.rule_id) {
    case "IAM-001": {
      if (/Action '\*'/.test(ev)) return "Over-permissive IAM Action (Action: '*')";
      const managed = ev.match(/managed policy (\S+)/);
      if (managed) return `Full-access managed policy attached (${managed[1]})`;
      const svc = ev.match(/service wildcard (\S+:\*)/);
      return svc ? `Over-permissive IAM Action (${svc[1]})` : "Over-permissive IAM Action";
    }
    case "IAM-002":
      return "Write access to every resource (Resource: '*')";
    case "IAM-003":
      return "Anyone can use this policy (Principal: '*')";
    case "IAM-004":
      return "Permissions that allow privilege escalation";
    case "S3-001":
      return /PublicRead/.test(ev) ? "S3 bucket is publicly readable" : "S3 bucket does not fully block public access";
    case "S3-002":
      return "S3 encryption is not declared in the template";
    case "NET-001":
      return "Sensitive ports are open to the internet";
    case "DDB-001":
      return /PointInTimeRecovery/.test(ev) ? "DynamoDB table has no point-in-time backups" : "DynamoDB encryption is not declared";
    case "COST-001":
      return "Unbudgeted NAT Gateway";
    case "COST-002":
      return "Larger instance than the template justifies";
    case "COST-003":
      return "Multi-AZ database doubles the base cost";
    case "COST-004":
      return "DynamoDB pays for fixed capacity around the clock";
    default:
      return f.title;
  }
}

/** 1-based line where a resource is defined in the editor text (CFN/SAM key, Terraform block, or any mention). */
export function findResourceLine(lines: string[], name: string): number | null {
  const esc = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const patterns = [
    new RegExp(`^\\s*[+]?\\s*["']?${esc}["']?\\s*:`),
    new RegExp(`^\\s*[+]?\\s*resource\\s+"[^"]+"\\s+"${esc}"`),
    new RegExp(`\\b${esc}\\b`),
  ];
  for (const re of patterns) {
    const i = lines.findIndex((l) => re.test(l));
    if (i >= 0) return i + 1;
  }
  return null;
}

/** Line number -> most severe finding on it (for the editor gutter). */
export function gutterMarks(lines: string[], findings: Finding[]): Map<number, Severity> {
  const marks = new Map<number, Severity>();
  for (const f of findings) {
    const ln = findResourceLine(lines, f.resource_name);
    if (ln == null) continue;
    const cur = marks.get(ln);
    if (!cur || SEVERITIES.indexOf(f.severity) < SEVERITIES.indexOf(cur)) marks.set(ln, f.severity);
  }
  return marks;
}

export const severityBreakdown = (counts: Audit["severity_counts"]) =>
  joinList(SEVERITIES.filter((s) => counts[s] > 0).map((s) => `${counts[s]} ${SEV_LABEL[s].toLowerCase()}`));
