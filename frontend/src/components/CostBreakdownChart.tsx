import type { Audit } from "../types";
import { usd } from "./ui";

// One series (share of the monthly total): a single hue, sorted, with every value labeled directly.
export default function CostBreakdownChart({ cost }: { cost: Audit["cost"] }) {
  const total = cost.total_monthly_usd;
  const items = [...cost.line_items].sort((a, b) => (b.monthly_usd ?? -1) - (a.monthly_usd ?? -1));

  return (
    <div className="flex flex-col gap-6">
      <div>
        <p className="text-sm text-slate-600">Estimated monthly total</p>
        <p className="text-3xl font-bold tracking-tight text-slate-900">{usd(total)}</p>
        {cost.unpriced_count > 0 && (
          <p className="mt-1 text-sm text-slate-600">
            Not included: {cost.unpriced_count} item{cost.unpriced_count === 1 ? "" : "s"} we could not price.
          </p>
        )}
      </div>

      {items.length === 0 ? (
        <p className="text-sm text-slate-600">We did not find any resources with a monthly cost in this template.</p>
      ) : (
        <ul className="flex flex-col gap-5">
          {items.map((li) => {
            const pct = li.monthly_usd != null && total > 0 ? (li.monthly_usd / total) * 100 : 0;
            const pctText = pct > 0 && pct < 1 ? "<1%" : `${Math.round(pct)}%`;
            return (
              <li key={li.resource_name}>
                <div className="flex items-baseline justify-between gap-4 text-sm">
                  <span className="min-w-0 [overflow-wrap:anywhere]">
                    <span className="font-semibold text-slate-900">{li.resource_name}</span>{" "}
                    <span className="text-slate-600">{li.resource_type}</span>
                  </span>
                  <span className="shrink-0 tabular-nums text-slate-900">
                    <span className="font-semibold">{usd(li.monthly_usd)}</span>
                    {li.monthly_usd != null && <span className="ml-2 inline-block w-10 text-right text-slate-600">{pctText}</span>}
                  </span>
                </div>
                <div className="mt-2 h-2.5 overflow-hidden rounded-sm bg-slate-100" aria-hidden>
                  <div className="h-full rounded-r-sm bg-brand-hover" style={{ width: `${pct}%`, minWidth: pct > 0 ? 2 : 0 }} />
                </div>
                <p className="mt-1.5 text-sm text-slate-600 [overflow-wrap:anywhere]">{li.basis}</p>
              </li>
            );
          })}
        </ul>
      )}

      <section className="rounded-lg border border-slate-200 bg-slate-50 p-4 text-sm leading-6 text-slate-600">
        <h3 className="font-semibold text-slate-900">How we estimate these costs</h3>
        <p className="mt-1">
          Every figure is calculated from published AWS On-Demand prices for Sydney ({cost.region}). AI is never used for pricing. Your real
          bill depends on usage, so we assume the following:
        </p>
        <ul className="mt-2 list-disc space-y-1 pl-5">
          {cost.assumptions.map((a) => (
            <li key={a}>{a.replace("NOT", "not").replace(" 24x7", " around the clock").replace(/ x /g, " × ")}</li>
          ))}
        </ul>
      </section>
    </div>
  );
}
