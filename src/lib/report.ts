export const MODULES = {
  subdomains: "Subdomains",
  dns: "DNS records",
  email: "Email security",
  headers: "HTTP security headers",
  tls: "TLS certificate",
} as const;

export type ModuleId = keyof typeof MODULES;
export type Grade = "A" | "B" | "C" | "D" | "E" | "F";
export type Finding = { label: string; value: string };
export type ModuleResult = { durationMs: number } & (
  | ({ status: "ok"; findings: Finding[]; raw: unknown } & (
    { score: number; grade: Grade } | { score: null; grade: null }
  ))
  | { status: "error"; score: null; grade: null; findings: []; raw: null; error: string }
);

export interface Report {
  id: string;
  domain: string;
  scannedAt: string;
  durationMs: number;
  riskScore: number | null;
  completedModules: number;
  modules: Record<ModuleId, ModuleResult>;
  demo?: true;
}
