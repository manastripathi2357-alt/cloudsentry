import type { Health } from "../types";
import { GitHubIcon, Icon } from "./icons";
import { SECONDARY_BTN } from "./ui";

const REPO_URL = "https://github.com/manastripathi2357-alt/AWS-Winter-League";

const STATUS = {
  checking: { text: "Checking API", cls: "border-slate-200 bg-slate-50 text-slate-600", dot: "bg-slate-400" },
  online: { text: "API Online", cls: "border-[#bbf7d0] bg-[#dcfce7] text-[#15803d]", dot: "bg-[#15803d]" },
  offline: { text: "API Offline", cls: "border-[#fecaca] bg-[#fee2e2] text-[#991b1b]", dot: "bg-[#991b1b]" },
};

export default function AppHeader({ health, onHistory }: { health: Health | null | "down"; onHistory: () => void }) {
  const s = STATUS[health === null ? "checking" : health === "down" ? "offline" : "online"];
  return (
    <header className="flex flex-wrap items-center gap-x-6 gap-y-3 border-b border-slate-200 bg-white px-4 py-4 sm:px-6">
      <div className="flex items-center gap-3">
        <svg viewBox="0 0 24 24" className="h-10 w-10 shrink-0" aria-hidden>
          <path d="M12 2 4 5v6c0 5.2 3.4 9.7 8 11 4.6-1.3 8-5.8 8-11V5z" fill="#3730a3" />
          <path d="m8.5 12 2.5 2.5 4.5-5" stroke="#fff" strokeWidth="2" fill="none" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-xl font-bold tracking-tight text-slate-900">CloudSentry</h1>
            <span className="rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 text-xs font-medium text-slate-600" title="AWS Region: Asia Pacific (Sydney)">
              {health && health !== "down" ? health.region : "ap-southeast-2"}
            </span>
          </div>
          <p className="text-sm text-slate-600">Serverless AWS IAM &amp; Cost Drift Auditor</p>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-3 md:ml-auto">
        <span role="status" className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-sm font-medium ${s.cls}`}>
          <span className={`h-2 w-2 rounded-full ${s.dot}`} aria-hidden />
          {s.text}
        </span>
        <button type="button" onClick={onHistory} className={SECONDARY_BTN}>
          <Icon name="clock" className="h-4 w-4" />
          Audit History
        </button>
        <a href={REPO_URL} target="_blank" rel="noreferrer" className={SECONDARY_BTN}>
          <GitHubIcon className="h-4 w-4" />
          GitHub Repository
        </a>
      </div>
    </header>
  );
}
