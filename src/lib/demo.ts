import type { Finding, ModuleId, ModuleResult, Report } from "./report";
import { getGrade, summarizeRisk } from "./scoring";

function sample(score: number | null, findings: Finding[], raw: unknown): ModuleResult {
  const rating = score === null ? { score, grade: null } : { score, grade: getGrade(score) };
  return { status: "ok", ...rating, findings, raw, durationMs: 0 };
}

export function createDemoReport(): Report {
  const records = { A: ["192.0.2.10"], AAAA: ["2001:db8::10"], MX: ["10 mail.example.com."],
    NS: ["ns1.example.com.", "ns2.example.com."], TXT: ['"v=spf1 mx ~all"'] };
  const headers = {
    "strict-transport-security": "max-age=31536000; includeSubDomains", "content-security-policy": "default-src 'self'",
    "x-frame-options": "DENY", "x-content-type-options": "nosniff", "referrer-policy": "", "permissions-policy": "",
  };
  const validTo = new Date(Date.now() + 47 * 86_400_000).toISOString();
  const modules: Record<ModuleId, ModuleResult> = {
    subdomains: sample(null, [{ label: "Discovered names", value: "4" }, { label: "Listed in report", value: "4" },
      { label: "Source", value: "Certificate Transparency · simulated results" }],
      { total: 4, names: ["api.example.com", "mail.example.com", "status.example.com", "www.example.com"] }),
    dns: sample(100, Object.entries(records).map(([label, values]) => ({ label, value: `${values.length} record(s)` })), records),
    email: sample(65, [{ label: "SPF", value: "~all · 1 estimated recursive lookup term (limit 10)" }, { label: "DMARC", value: "p=none · no aggregate reporting" },
      { label: "DKIM", value: "selector1" }], {
      spf: { records: ["v=spf1 mx ~all"], all: "~all", lookups: 1, recursive: { count: 1, status: "estimated" } },
      dmarc: { records: ["v=DMARC1; p=none"], policy: "none", aggregateReports: false },
      dkim: { selector1: ["v=DKIM1; p=EXAMPLE"] },
    }),
    headers: sample(80, [{ label: "Graded endpoint", value: "https://example.com/ (HTTP 200)" },
      ...Object.entries(headers).map(([label, value]) => ({ label, value: value || "Not set" }))],
      { url: "https://example.com/", status: 200, headers }),
    tls: sample(100, [{ label: "Issuer", value: "Example Certificate Authority" }, { label: "Expires", value: validTo.slice(0, 10) },
      { label: "Days remaining", value: "47" }, { label: "Trust and hostname", value: "Verified" }],
      { issuer: { O: "Example Certificate Authority" }, subject: { CN: "example.com" }, validTo,
        daysRemaining: 47, authorized: true, subjectAltName: "DNS:example.com, DNS:www.example.com" }),
  };
  return { demo: true, id: "demo", domain: "example.com", scannedAt: new Date().toISOString(), durationMs: 0,
    ...summarizeRisk(modules), modules };
}
