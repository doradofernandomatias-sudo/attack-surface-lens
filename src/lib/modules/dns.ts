import { fetchJson } from "./source";

export const DNS_TYPES = { A: 1, AAAA: 28, MX: 15, NS: 2, TXT: 16 } as const;
export type DnsType = keyof typeof DNS_TYPES;
export type AddressRecords = { A: string[]; AAAA: string[] };

export function parseDnsResponse(payload: unknown, type: DnsType): string[] {
  if (!payload || typeof payload !== "object" || !("Status" in payload)) throw new Error("Invalid DNS response.");
  if (payload.Status === 3) return [];
  if (payload.Status !== 0 || ("TC" in payload && payload.TC === true)) {
    throw new Error("DNS resolver could not complete the query.");
  }
  if (!("Answer" in payload)) return [];
  if (!Array.isArray(payload.Answer)) throw new Error("Invalid DNS answers.");
  return [...new Set(payload.Answer.flatMap((record: unknown) => {
    if (!record || typeof record !== "object" || !("type" in record) || record.type !== DNS_TYPES[type]) return [];
    if (!("data" in record) || typeof record.data !== "string") throw new Error("Invalid DNS record.");
    return [record.data];
  }))];
}

export function parseTxt(record: string): string {
  const chunks = [...record.matchAll(/"((?:[^"\\]|\\.)*)"/g)];
  return chunks.length ? chunks.map((chunk) => chunk[1].replace(/\\(\d{3}|.)/g, (_, escaped: string) =>
    /^\d{3}$/.test(escaped) ? String.fromCharCode(Number(escaped)) : escaped)).join("") : record;
}

export async function lookupDns(name: string, type: DnsType, signal: AbortSignal) {
  const url = new URL("https://cloudflare-dns.com/dns-query");
  url.search = new URLSearchParams({ name, type }).toString();
  return parseDnsResponse(await fetchJson(url, signal, 64 * 1024, "application/dns-json"), type);
}

export async function scanDns(domain: string, addresses: AddressRecords, signal: AbortSignal) {
  const [MX, NS, TXT] = await Promise.all((["MX", "NS", "TXT"] as const).map((type) => lookupDns(domain, type, signal)));
  const records = { ...addresses, MX, NS, TXT };
  const nullMx = MX.length === 1 && /^0\s+\.$/.test(MX[0]);
  return {
    score: 80 + (NS.length ? 20 : 0),
    findings: Object.entries(records).map(([label, values]) =>
      ({ label, value: label === "MX" && nullMx ? "Null MX · accepts no mail" : `${values.length} record(s)` })),
    raw: records,
  };
}
