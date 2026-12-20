import type { Audit, Health, HistoryItem } from "./types";

// The deployed CloudSentry API (public endpoint, not a secret). `.env*` files are gitignored and therefore
// not uploaded to the Amplify build, so the default must live in code; VITE_API_URL still overrides it.
const DEFAULT_API_URL = "https://uk4cuz2vb0.execute-api.ap-southeast-2.amazonaws.com";
export const API_URL = ((import.meta.env.VITE_API_URL as string | undefined) || DEFAULT_API_URL).replace(/\/$/, "");

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  if (!API_URL) throw new ApiError(0, "VITE_API_URL is not configured.");
  let res: Response;
  try {
    res = await fetch(API_URL + path, {
      ...init,
      headers: { "content-type": "application/json", ...(init?.headers ?? {}) },
    });
  } catch {
    throw new ApiError(0, "Network error: the CloudSentry API is unreachable.");
  }
  const text = await res.text();
  const body = text ? JSON.parse(text) : {};
  if (!res.ok) throw new ApiError(res.status, body.message ?? `Request failed (${res.status})`);
  return body as T;
}

export const getHealth = () => request<Health>("/health");
export const runAudit = (template: string) =>
  request<Audit>("/audit", { method: "POST", body: JSON.stringify({ template }) });
export const getHistory = () => request<{ items: HistoryItem[]; count: number }>("/history");
export const getAudit = (id: string) => request<Audit>(`/history/${encodeURIComponent(id)}`);
