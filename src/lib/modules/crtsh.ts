import { fetchJson } from "./source";
import { normalizeDomain } from "../validate/domain";

const DISPLAY_LIMIT = 150;

export function parseSubdomains(payload: unknown, domain: string) {
  if (!Array.isArray(payload)) throw new Error("Invalid Certificate Transparency response.");
  const names = new Set<string>();
  for (const row of payload) {
    if (!row || typeof row.name_value !== "string") continue;
    for (const name of row.name_value.split("\n")) {
      try {
        const hostname = normalizeDomain(name.trim().replace(/^\*\./, ""));
        if (hostname.endsWith(`.${domain}`)) names.add(hostname);
      } catch {
        continue;
      }
    }
  }
  return { total: names.size, names: [...names].sort().slice(0, DISPLAY_LIMIT) };
}

export async function scanSubdomains(domain: string, signal: AbortSignal) {
  const url = new URL("https://crt.sh/");
  url.search = new URLSearchParams({ q: `%.${domain}`, output: "json" }).toString();
  const result = parseSubdomains(await fetchJson(url, signal, 2 * 1024 * 1024), domain);
  return {
    score: Math.max(60, 100 - Math.ceil(result.total / 5) * 5),
    findings: [
      { label: "Discovered names", value: String(result.total) },
      { label: "Listed in report", value: String(result.names.length) },
      { label: "Source", value: "Certificate Transparency · historical, not proof of a live host" },
    ],
    raw: result,
  };
}
