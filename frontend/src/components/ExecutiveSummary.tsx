import type { Audit } from "../types";
import { headline, plural, severityBreakdown, usd } from "./ui";

/** Readable summary built only from the audit's own numbers (used when Bedrock did not write one). */
function writeSummary(a: Audit): string[] {
  const priced = a.cost.line_items.filter((l) => l.monthly_usd != null).sort((x, y) => y.monthly_usd! - x.monthly_usd!);
  const total = a.cost.total_monthly_usd;
  const cost =
    total > 0 && priced.length
      ? `At On-Demand prices in Sydney, this template would cost about ${usd(total)} per month. The largest item is ${priced[0].resource_name}, at about ${usd(priced[0].monthly_usd)} per month.`
      : "We did not find any priced resources in this template.";
  if (a.total_findings === 0) {
    return [
      `This template scored ${a.risk_score} out of 100, which is a grade ${a.grade}. It passed all ${a.rules_evaluated} checks, covering IAM permissions, network exposure, storage, backups and cost.`,
      cost,
    ];
  }
  const top = a.findings[0];
  return [
    `This template scored ${a.risk_score} out of 100, which is a grade ${a.grade}. We found ${plural(a.total_findings, "issue")}: ${severityBreakdown(a.severity_counts)}.`,
    `Start with ${top.resource_name}, which has the most serious issue: “${headline(top)}”. ${top.remediation_summary}`,
    cost,
  ];
}

export default function ExecutiveSummary({ audit }: { audit: Audit }) {
  const { ai } = audit;
  const onHold = /operation not allowed/i.test(ai.fallback_reason ?? "");
  const paragraphs = ai.ai_generated ? ai.executive_summary.split(/\n+/) : writeSummary(audit);

  return (
    <div className="flex flex-col gap-6 text-[15px] leading-7 text-slate-700">
      <div className="flex max-w-[70ch] flex-col gap-4">
        {paragraphs.map((p) => (
          <p key={p}>{p}</p>
        ))}
      </div>

      {audit.findings.length > 1 && (
        <section>
          <h3 className="font-semibold text-slate-900">What to fix first</h3>
          <ol className="mt-2 list-decimal space-y-1 pl-5">
            {audit.findings.slice(0, 3).map((f) => (
              <li key={f.rule_id + f.resource_name}>
                {headline(f)} <span className="text-slate-600">on {f.resource_name}</span>
              </li>
            ))}
          </ol>
        </section>
      )}

      <section className="rounded-lg border border-slate-200 bg-slate-50 p-4 text-sm leading-6 text-slate-600">
        <h3 className="font-semibold text-slate-900">How this summary was written</h3>
        {ai.ai_generated ? (
          <p className="mt-1">
            Amazon Bedrock ({ai.model_id}) wrote this text from the rule engine's findings. The findings, score and costs come from fixed rules,
            not from AI.
          </p>
        ) : (
          <p className="mt-1">
            This summary comes from deterministic checks: the same template always gives the same result, and no AI wrote any of it.{" "}
            {onHold
              ? "CloudSentry can also use Amazon Bedrock to write this section. That integration is built and tested with mocked responses, but AWS currently has this new account under an automated verification hold, so live Bedrock requests are refused (error 400, “Operation not allowed”, in ap-southeast-2)."
              : audit.total_findings === 0
                ? "With no issues to explain, CloudSentry did not need to call Amazon Bedrock."
                : "Amazon Bedrock was not available for this audit."}
          </p>
        )}
        {ai.guardrail_events.length > 0 && (
          <ul className="mt-2 list-disc pl-5">
            {ai.guardrail_events.map((e) => (
              <li key={e}>{e}</li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
