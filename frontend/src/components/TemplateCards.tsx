import { PRESETS, type Preset } from "../data/presets";
import { Icon } from "./icons";

export default function TemplateCards({ active, onPick }: { active: string | null; onPick: (p: Preset) => void }) {
  return (
    <section aria-labelledby="templates-heading" className="px-4 pt-6 sm:px-6">
      <h2 id="templates-heading" className="mb-3 text-base font-semibold text-slate-900">
        1. Select a Sample Template to Audit:
      </h2>
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {PRESETS.map((p) => {
          const on = active === p.id;
          return (
            <button
              key={p.id}
              type="button"
              aria-pressed={on}
              onClick={() => onPick(p)}
              className={`flex items-start gap-3 rounded-lg border p-4 text-left transition ${
                on ? "border-brand-hover bg-white shadow-md ring-1 ring-brand-hover" : "border-slate-200 bg-white shadow-sm hover:border-slate-300 hover:shadow-md"
              }`}
            >
              <span className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-md ${on ? "bg-brand text-white" : "bg-brand-tint text-brand"}`}>
                <Icon name={p.icon} />
              </span>
              <span>
                <span className="block text-sm font-semibold text-slate-900">{p.label}</span>
                <span className="mt-1 block text-sm leading-5 text-slate-600">{p.description}</span>
              </span>
            </button>
          );
        })}
      </div>
    </section>
  );
}
