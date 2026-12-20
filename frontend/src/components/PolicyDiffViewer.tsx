import { useMemo, useState } from "react";
import type { PolicyRewrite } from "../types";
import { CopyButton } from "./ui";

type Op = { kind: " " | "-" | "+"; text: string };

/** Line diff via LCS (policies are small, so O(n*m) is fine). */
function diffLines(a: string[], b: string[]): Op[] {
  const n = a.length;
  const m = b.length;
  const dp = Array.from({ length: n + 1 }, () => new Array<number>(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i--)
    for (let j = m - 1; j >= 0; j--) dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
  const out: Op[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      out.push({ kind: " ", text: a[i] });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) out.push({ kind: "-", text: a[i++] });
    else out.push({ kind: "+", text: b[j++] });
  }
  while (i < n) out.push({ kind: "-", text: a[i++] });
  while (j < m) out.push({ kind: "+", text: b[j++] });
  return out;
}

const ROW: Record<Op["kind"], string> = {
  " ": "border-transparent text-slate-700",
  "-": "border-red-500 bg-red-50 text-[#991b1b]",
  "+": "border-green-600 bg-green-50 text-green-800",
};

function Side({ title, ops }: { title: string; ops: Op[] }) {
  return (
    <div className="min-w-0 overflow-hidden rounded-lg border border-slate-200">
      <h3 className="border-b border-slate-200 bg-slate-50 px-4 py-2 text-sm font-semibold text-slate-900">{title}</h3>
      <div className="overflow-x-auto py-2" tabIndex={0} role="region" aria-label={title}>
        <pre className="w-max min-w-full font-mono text-[13px] leading-[21px]">
          {ops.map((o, k) => (
            <div key={k} className={`border-l-4 px-3 ${ROW[o.kind]}`}>
              <span className="mr-2 select-none font-medium">{o.kind}</span>
              {o.text}
            </div>
          ))}
        </pre>
      </div>
    </div>
  );
}

export default function PolicyDiffViewer({ rewrites }: { rewrites: PolicyRewrite[] }) {
  const [idx, setIdx] = useState(0);
  const rw = rewrites[idx];
  const ops = useMemo(
    () => (rw ? diffLines(JSON.stringify(rw.original, null, 2).split("\n"), JSON.stringify(rw.rewritten, null, 2).split("\n")) : []),
    [rw],
  );

  if (!rw) {
    return <p className="text-sm leading-6 text-slate-600">None of the IAM policies in this template need a rewrite.</p>;
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        {rewrites.length > 1 ? (
          <label className="flex min-w-0 flex-col gap-1 text-sm font-medium text-slate-900">
            Policy to review
            <select
              value={idx}
              onChange={(e) => setIdx(Number(e.target.value))}
              className="max-w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm font-normal text-slate-700"
            >
              {rewrites.map((r, i) => (
                <option key={`${r.resource_name}:${r.location}`} value={i}>
                  {r.resource_name} – {r.location}
                </option>
              ))}
            </select>
          </label>
        ) : (
          <p className="text-sm font-medium text-slate-900">
            {rw.resource_name} – {rw.location}
          </p>
        )}
        <CopyButton key={idx} text={JSON.stringify(rw.rewritten, null, 2)} label="Copy Policy" />
      </div>

      <div className="grid grid-cols-1 gap-4 2xl:grid-cols-2">
        <Side title="Before: your current policy" ops={ops.filter((o) => o.kind !== "+")} />
        <Side title="After: suggested least-privilege policy" ops={ops.filter((o) => o.kind !== "-")} />
      </div>

      <div className="text-sm leading-6 text-slate-600">
        {rw.notes && <p>{rw.notes}</p>}
        <p>
          {rw.source === "bedrock"
            ? "This rewrite was drafted by Amazon Bedrock and re-checked by the CloudSentry rule engine."
            : "This rewrite comes from a fixed template, not from AI."}{" "}
          Replace any REPLACE-WITH placeholders with your own values before you use it.
        </p>
      </div>
    </div>
  );
}
