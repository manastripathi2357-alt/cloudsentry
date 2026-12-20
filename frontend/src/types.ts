export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
export type Pillar = "Security" | "Cost Optimization" | "Reliability";

export interface Finding {
  rule_id: string;
  severity: Severity;
  resource_name: string;
  resource_type: string;
  pillar: Pillar;
  title: string;
  evidence: string;
  remediation_summary: string;
  score_deduction: number;
}

export interface CostLine {
  resource_name: string;
  resource_type: string;
  monthly_usd: number | null;
  basis: string;
  priced: boolean;
}

export interface PolicyRewrite {
  resource_name: string;
  location: string;
  original: unknown;
  rewritten: unknown;
  notes: string;
  source: "bedrock" | "template";
}

export interface AiResult {
  source: "bedrock" | "fallback";
  ai_generated: boolean;
  model_id: string | null;
  fallback_reason: string | null;
  executive_summary: string;
  key_risks: string[];
  policy_rewrites: PolicyRewrite[];
  guardrail_events: string[];
  latency_ms: number;
}

export interface Audit {
  audit_id: string;
  created_at: string;
  input: {
    format: "cloudformation" | "terraform" | "pr_diff";
    format_label: string;
    resource_count: number;
    resource_types: string[];
    char_count: number;
  };
  risk_score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  severity_counts: Record<Severity, number>;
  total_findings: number;
  rules_evaluated: number;
  findings: Finding[];
  cost: {
    currency: string;
    region: string;
    total_monthly_usd: number;
    line_items: CostLine[];
    unpriced_count: number;
    assumptions: string[];
    source: string;
  };
  ai: AiResult;
  warnings: { code: string; message: string }[];
  timings_ms: { parse: number; rules_and_pricing: number; bedrock: number };
  persistence?: { saved: boolean; error?: string };
  reports?: { json_url: string; markdown_url: string; expires_in_seconds: number } | null;
}

export interface HistoryItem {
  audit_id: string;
  created_at: string;
  format: string;
  format_label: string;
  resource_count: number;
  risk_score: number;
  grade: Audit["grade"];
  total_findings: number;
  severity_counts: Record<Severity, number>;
  monthly_cost_usd: number;
  ai_source: string;
}

export interface Health {
  status: string;
  region: string;
  rules_active: number;
  bedrock_model_id: string;
  version: string;
}
