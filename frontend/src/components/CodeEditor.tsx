import { memo, useEffect, useMemo, useRef, type ReactNode } from "react";
import type { Severity } from "../types";
import { PlayIcon, Spinner } from "./icons";
import { SEV_BADGE, SEV_LABEL } from "./ui";

const LINE_PX = 21;
const PAD_PX = 12;

const C = { key: "#3730a3", text: "#1e293b", str: "#15803d", type: "#b45309", punct: "#64748b", comment: "#64748b" };

// intrinsic tags and AWS types | quoted strings | literals | punctuation
const TOKEN = /(![A-Za-z:]+|AWS::[A-Za-z0-9:]+)|("(?:[^"\\]|\\.)*"|'[^']*')|\b(true|false|null|\d+(?:\.\d+)?)\b|([{}[\],=:|>])/g;

function tokens(text: string): ReactNode[] {
  const out: ReactNode[] = [];
  let last = 0;
  for (const m of text.matchAll(TOKEN)) {
    const i = m.index ?? 0;
    if (i > last) out.push(<span key={`t${last}`} style={{ color: C.text }}>{text.slice(last, i)}</span>);
    const color = m[1] || m[3] ? C.type : m[2] ? C.str : C.punct;
    out.push(<span key={`m${i}`} style={{ color }}>{m[0]}</span>);
    last = i + m[0].length;
  }
  if (last < text.length) out.push(<span key={`t${last}`} style={{ color: C.text }}>{text.slice(last)}</span>);
  return out;
}

function highlightLine(line: string): ReactNode[] {
  const comment = line.match(/^(\s*)#.*$/) ? 0 : line.search(/\s#\s/);
  const code = comment >= 0 ? line.slice(0, comment) : line;
  const out: ReactNode[] = [];
  const km =
    code.match(/^(\s*[+-]?\s*(?:- )?)("[^"]*"|'[^']*'|[^\s:#'"{}[\],][^:#]*?)(?=:(?:\s|$))/) ??
    code.match(/^(\s*[+-]?\s*)([A-Za-z_][\w-]*)(?=\s*(?:=|"|\{))/);
  if (km) {
    out.push(<span key="i" style={{ color: C.punct }}>{km[1]}</span>);
    out.push(<span key="k" style={{ color: C.key }}>{km[2]}</span>);
    out.push(...tokens(code.slice(km[0].length)));
  } else {
    out.push(...tokens(code));
  }
  if (comment >= 0) out.push(<span key="c" style={{ color: C.comment }}>{line.slice(comment)}</span>);
  return out;
}

const Highlighted = memo(function Highlighted({ lines }: { lines: string[] }) {
  return (
    <>
      {lines.map((l, i) => (
        <div key={i} style={{ height: LINE_PX }}>
          {l ? highlightLine(l) : " "}
        </div>
      ))}
    </>
  );
});

function formatLabel(text: string): string {
  if (!text.trim()) return "No input yet";
  if (/^diff --git /m.test(text) || /^@@ .* @@/m.test(text)) return "GitHub PR Diff";
  if (/^\s*(resource|data|provider|module|variable|terraform)\s+("|\{)/m.test(text)) return "Terraform (HCL)";
  return `AWS SAM / CloudFormation (${text.trimStart().startsWith("{") ? "JSON" : "YAML"})`;
}

interface Props {
  value: string;
  onChange: (v: string) => void;
  onRun: () => void;
  loading: boolean;
  marks: Map<number, Severity>;
  jump: { line: number; n: number } | null;
}

export default function CodeEditor({ value, onChange, onRun, loading, marks, jump }: Props) {
  const ta = useRef<HTMLTextAreaElement>(null);
  const layer = useRef<HTMLDivElement>(null);
  const gutter = useRef<HTMLDivElement>(null);
  const lines = useMemo(() => value.split("\n"), [value]);

  const sync = () => {
    const t = ta.current;
    if (!t) return;
    if (layer.current) {
      layer.current.scrollTop = t.scrollTop;
      layer.current.scrollLeft = t.scrollLeft;
    }
    if (gutter.current) gutter.current.scrollTop = t.scrollTop;
  };
  useEffect(sync, [value]);

  // Jump to a finding's line: bring the editor into view, scroll to the line and select it.
  useEffect(() => {
    const t = ta.current;
    if (!jump || !t) return;
    const start = lines.slice(0, jump.line - 1).reduce((n, l) => n + l.length + 1, 0);
    t.focus({ preventScroll: true });
    t.setSelectionRange(start, start + (lines[jump.line - 1]?.length ?? 0));
    t.scrollTop = Math.max(0, (jump.line - 4) * LINE_PX);
    t.scrollLeft = 0;
    sync();
    t.scrollIntoView({ block: "nearest" });
    // Runs only when a jump is requested, not when the text changes.
  }, [jump]);

  return (
    <div className="flex h-[70vh] flex-col rounded-lg border border-slate-200 bg-white shadow-sm xl:h-[calc(100vh-19.5rem)] xl:min-h-[26rem]">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-slate-200 px-4 py-3">
        <h2 className="text-base font-semibold text-slate-900">
          <label htmlFor="template">Infrastructure as Code</label>
        </h2>
        <span className="rounded-md bg-brand-tint px-2 py-0.5 text-xs font-medium text-brand">{formatLabel(value)}</span>
        <span className="ml-auto text-sm tabular-nums text-slate-600">{lines.length} lines</span>
      </div>

      <div className="flex min-h-0 flex-1 p-4 pb-0">
        <div className="flex min-h-0 min-w-0 flex-1 overflow-hidden rounded-lg border border-slate-200 bg-white focus-within:border-brand-hover focus-within:ring-1 focus-within:ring-brand-hover">
          <div
            ref={gutter}
            aria-hidden
            className="code-metrics shrink-0 select-none overflow-hidden border-r border-slate-200 bg-slate-50 text-right"
            style={{ paddingTop: PAD_PX, paddingBottom: 64, width: `calc(${Math.max(2, String(lines.length).length)}ch + 26px)` }}
          >
            {lines.map((_, i) => {
              const sev = marks.get(i + 1);
              return (
                <div
                  key={i}
                  title={sev ? `${SEV_LABEL[sev]} finding on line ${i + 1}` : undefined}
                  className={`pr-2.5 ${sev ? `${SEV_BADGE[sev]} font-medium` : "text-slate-500"}`}
                  style={{ height: LINE_PX }}
                >
                  {i + 1}
                </div>
              );
            })}
          </div>
          <div className="relative min-w-0 flex-1">
            <div ref={layer} aria-hidden className="code-metrics pointer-events-none absolute inset-0 overflow-hidden" style={{ padding: `${PAD_PX}px 14px 64px` }}>
              <div style={{ width: "max-content", minWidth: "100%", paddingRight: 64 }}>
                <Highlighted lines={lines} />
              </div>
            </div>
            <textarea
              ref={ta}
              id="template"
              value={value}
              wrap="off"
              spellCheck={false}
              autoCapitalize="off"
              autoCorrect="off"
              onChange={(e) => onChange(e.target.value)}
              onScroll={sync}
              onKeyDown={(e) => {
                if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
                  e.preventDefault();
                  onRun();
                }
              }}
              placeholder="Paste a CloudFormation or SAM template, Terraform, or a GitHub PR diff"
              className="code-metrics absolute inset-0 h-full w-full resize-none overflow-auto bg-transparent text-transparent caret-slate-900 outline-none placeholder:text-slate-500"
              style={{ padding: `${PAD_PX}px 14px` }}
            />
          </div>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 p-4">
        <p className="text-sm text-slate-600">Choose a sample above, or paste your own code.</p>
        <button
          type="button"
          onClick={onRun}
          disabled={loading || !value.trim()}
          title="Keyboard shortcut: Ctrl+Enter"
          className="ml-auto inline-flex items-center gap-2 whitespace-nowrap rounded-md bg-[#4338ca] px-5 py-2.5 text-sm font-bold text-white shadow-md transition-colors hover:bg-[#312e81] disabled:cursor-not-allowed disabled:opacity-60"
        >
          {loading ? <Spinner /> : <PlayIcon />}
          {loading ? "Running Audit…" : "Run Security Audit"}
        </button>
      </div>
    </div>
  );
}
