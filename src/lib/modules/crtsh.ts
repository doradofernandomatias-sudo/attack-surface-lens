import { normalizeDomain } from "../validate/domain";
import { fetchJson } from "./source";

const DISPLAY_LIMIT = 150;
const RESPONSE_LIMIT = 2 * 1024 * 1024;
const PRIMARY_TIMEOUT_MS = 8_000;

function collectSubdomains(candidates: string[], domain: string) {
  const names = new Set<string>();
  for (const name of candidates) {
    try {
      const hostname = normalizeDomain(name.trim().replace(/^\*\./, ""));
      if (hostname.endsWith(`.${domain}`)) names.add(hostname);
    } catch {
      continue;
    }
  }
  return { total: names.size, names: [...names].sort().slice(0, DISPLAY_LIMIT) };
}

export function parseSubdomains(payload: unknown, domain: string) {
  if (!Array.isArray(payload)) throw new Error("Invalid Certificate Transparency response.");
  return collectSubdomains(payload.flatMap((row) =>
    typeof row?.name_value === "string" ? row.name_value.split("\n") : []), domain);
}

async function lookupSubdomains(domain: string, signal: AbortSignal) {
  const url = new URL("https://crt.sh/");
  url.search = new URLSearchParams({ q: `%.${domain}`, output: "json" }).toString();
  try {
    const primarySignal = AbortSignal.any([signal, AbortSignal.timeout(PRIMARY_TIMEOUT_MS)]);
    const result = parseSubdomains(await fetchJson(url, primarySignal, RESPONSE_LIMIT), domain);
    return { ...result, source: "crt.sh" };
  } catch (primaryError) {
    signal.throwIfAborted();
    const fallback = new URL("https://api.certspotter.com/v1/issuances");
    fallback.search = new URLSearchParams({ domain, include_subdomains: "true", expand: "dns_names" }).toString();
    try {
      const payload = await fetchJson(fallback, signal, RESPONSE_LIMIT, "application/json");
      if (!Array.isArray(payload)) throw new Error("Invalid Cert Spotter response.");
      const candidates = payload.flatMap((row) => Array.isArray(row?.dns_names)
        ? row.dns_names.filter((name: unknown): name is string => typeof name === "string") : []);
      return { ...collectSubdomains(candidates, domain), source: "Cert Spotter" };
    } catch {
      throw primaryError;
    }
  }
}

export async function scanSubdomains(domain: string, signal: AbortSignal) {
  const result = await lookupSubdomains(domain, signal);
  return {
    score: Math.max(60, 100 - Math.ceil(result.total / 5) * 5),
    findings: [
      { label: "Discovered names", value: String(result.total) },
      { label: "Listed in report", value: String(result.names.length) },
      { label: "Source", value: result.source === "crt.sh" ? "crt.sh · historical, not proof of a live host" :
        "Cert Spotter fallback · first page of unexpired issuances" },
    ],
    raw: result,
  };
}
