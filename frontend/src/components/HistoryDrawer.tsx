import { useEffect, useRef, useState } from "react";
import { getHistory } from "../api";
import type { HistoryItem } from "../types";
import { Icon } from "./icons";
import { plural, reportState, usd } from "./ui";

const GRADE = {
  pass: "border-[#bbf7d0] bg-[#dcfce7] text-[#15803d]",
  warn: "border-[#fde68a] bg-[#fef3c7] text-[#b45309]",
  fail: "border-[#fecaca] bg-[#fee2e2] text-[#991b1b]",
};

/** Mounted only while open; a native modal dialog handles focus trapping, Escape and focus return. */
export default function HistoryDrawer({ onClose, onSelect }: { onClose: () => void; onSelect: (id: string) => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  const [items, setItems] = useState<HistoryItem[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const d = ref.current;
    if (d && !d.open) d.showModal();
    getHistory()
      .then((r) => setItems(r.items))
      .catch((e: Error) => setError(e.message));
    return () => d?.close();
  }, []);

  return (
    <dialog
      ref={ref}
      aria-labelledby="history-heading"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => e.target === e.currentTarget && onClose()}
      className="fixed inset-y-0 left-auto right-0 m-0 h-dvh max-h-none w-full max-w-md border-l border-slate-200 bg-white text-slate-900 shadow-md backdrop:bg-slate-900/40"
    >
      <div className="flex h-full flex-col">
        <div className="flex items-start justify-between gap-4 border-b border-slate-200 px-6 py-4">
          <div>
            <h2 id="history-heading" className="text-base font-semibold">
              Audit History
            </h2>
            <p className="text-sm text-slate-600">The 20 most recent audits, kept for 30 days</p>
          </div>
          <button type="button" onClick={onClose} aria-label="Close audit history" className="rounded-md p-2 text-slate-600 hover:bg-slate-100">
            <Icon name="close" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-4">
          {error && <p className="rounded-md border border-red-200 bg-red-50 p-4 text-sm text-[#991b1b]">{error}</p>}
          {!error && items === null && <p className="p-2 text-sm text-slate-600">Loading audits…</p>}
          {items?.length === 0 && <p className="p-2 text-sm text-slate-600">No audits yet. Run one to see it here.</p>}
          <ul className="flex flex-col gap-3">
            {items?.map((it) => (
              <li key={it.audit_id}>
                <button
                  type="button"
                  onClick={() => onSelect(it.audit_id)}
                  className="flex w-full items-center gap-4 rounded-lg border border-slate-200 bg-white p-4 text-left shadow-sm transition hover:border-slate-300 hover:shadow-md"
                >
                  <span
                    className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-md border text-lg font-bold ${GRADE[reportState(it.risk_score, it.total_findings)]}`}
                  >
                    <span className="sr-only">Grade </span>
                    {it.grade}
                  </span>
                  <span className="min-w-0 text-sm leading-5">
                    <span className="block font-semibold tabular-nums">
                      {it.risk_score}/100 • {plural(it.total_findings, "issue")} • {usd(it.monthly_cost_usd)}/mo
                    </span>
                    <span className="mt-0.5 block text-slate-600">
                      {new Date(it.created_at).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}
                    </span>
                    <span className="block text-slate-600">
                      {it.format_label}, {plural(it.resource_count, "resource")}
                    </span>
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </dialog>
  );
}
