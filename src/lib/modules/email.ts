import { getDomain } from "tldts";
import { lookupDns, parseTxt } from "./dns";

export const DKIM_SELECTORS = ["google", "default", "selector1", "selector2", "k1", "mail", "dkim", "s1", "s2"];
const SPF_LOOKUP_LIMIT = 10;
const SPF_LOOKUP_TERM = /^[+?~-]?(?:include:|a(?:[:/]|$)|mx(?:[:/]|$)|ptr(?::|$)|exists:)|^redirect=/i;
const SPF_ALL = /^[+?~-]?all$/i;

function parseTags(record: string) {
  return new Map(record.split(";").flatMap((tag) => {
    const index = tag.indexOf("=");
    return index > 0 ? [[tag.slice(0, index).trim().toLowerCase(), tag.slice(index + 1).trim()] as const] : [];
  }));
}

function readSpf(txt: string[]) {
  const records = txt.map(parseTxt).filter((record) => /^v=spf1(?:\s|$)/i.test(record));
  const terms = records.length === 1 ? records[0].trim().split(/\s+/).slice(1) : [];
  return { records, terms };
}

export function parseSpf(txt: string[]) {
  const { records, terms } = readSpf(txt);
  const all = terms.find((term) => SPF_ALL.test(term));
  return {
    records,
    all: all ? (all.length === 3 ? "+all" : all.toLowerCase()) : null,
    lookups: terms.filter((term) => SPF_LOOKUP_TERM.test(term)).length,
  };
}

async function estimateSpfLookups(domain: string, txt: string[], signal: AbortSignal) {
  const path = new Set([domain]);
  let count = 0;
  let incomplete = false;

  async function visit(records: string[]): Promise<void> {
    const spf = readSpf(records);
    if (spf.records.length !== 1) {
      incomplete = true;
      return;
    }
    const reachable = spf.terms.filter((term) => !/^redirect=/i.test(term));
    const all = reachable.findIndex((term) => SPF_ALL.test(term));
    const redirect = spf.terms.find((term) => /^redirect=/i.test(term));
    const terms = all === -1 ? [...reachable, ...(redirect ? [redirect] : [])] : reachable.slice(0, all);
    for (const term of terms) {
      if (!SPF_LOOKUP_TERM.test(term)) continue;
      if (++count > SPF_LOOKUP_LIMIT) return;
      const target = term.match(/^(?:[+?~-]?include:|redirect=)(.*)$/i)?.[1];
      if (target === undefined) continue;
      const name = target.toLowerCase().replace(/\.$/, "");
      if (name.length > 253 || !name.split(".").every((label) => /^[a-z\d_-]{1,63}$/i.test(label)) || path.has(name)) {
        incomplete = true;
        continue;
      }
      path.add(name);
      try {
        await visit(await lookupDns(name, "TXT", signal));
      } catch {
        signal.throwIfAborted();
        incomplete = true;
      } finally {
        path.delete(name);
      }
      if (count > SPF_LOOKUP_LIMIT) return;
    }
  }

  await visit(txt);
  return { count, status: count > SPF_LOOKUP_LIMIT ? "over-limit" : incomplete ? "incomplete" : "estimated" };
}

function dmarcPolicy(value: string | undefined) {
  const policy = value?.toLowerCase();
  return policy === "none" || policy === "quarantine" || policy === "reject" ? policy : null;
}

function isReportingUri(value: string) {
  const [uri, limit, extra] = value.trim().split("!");
  if (extra !== undefined || (limit !== undefined && !/^\d+[kmgt]?$/i.test(limit))) return false;
  if (!/^[a-z][a-z\d+.-]*:(?:[\w.\-~:/?#[\]@$&'()*+;=]|%[a-f\d]{2})+$/i.test(uri) || !URL.canParse(uri)) return false;
  const url = new URL(uri);
  return url.protocol !== "mailto:" || /^[^@]+@[^@]+$/.test(url.pathname);
}

export function parseDmarc(txt: string[], useSubdomainPolicy = false) {
  const records = txt.map(parseTxt).filter((record) => /^v\s*=\s*DMARC1(?:\s*;|$)/i.test(record));
  const tags = parseTags(records.length === 1 ? records[0] : "");
  const policy = dmarcPolicy(tags.get("p"));
  const subdomainPolicy = dmarcPolicy(tags.get("sp"));
  const aggregateReports = tags.get("rua")?.split(",").some(isReportingUri) ?? false;
  const effectivePolicy = !policy || (tags.has("sp") && !subdomainPolicy)
    ? (aggregateReports ? "none" : null)
    : (useSubdomainPolicy ? subdomainPolicy ?? policy : policy);
  return { records, policy: effectivePolicy, aggregateReports };
}

async function lookupDmarc(domain: string, signal: AbortSignal) {
  const local = parseDmarc(await lookupDns(`_dmarc.${domain}`, "TXT", signal));
  const organization = getDomain(domain, { allowPrivateDomains: true });
  if (local.records.length || !organization || organization === domain) return { ...local, inheritedFrom: undefined };

  const inherited = parseDmarc(await lookupDns(`_dmarc.${organization}`, "TXT", signal), true);
  return { ...inherited, inheritedFrom: inherited.policy ? organization : undefined };
}

export function parseDkim(txt: string[]): string[] {
  return txt.map(parseTxt).filter((record) => {
    const tags = parseTags(record);
    return (!tags.has("v") || tags.get("v")?.toUpperCase() === "DKIM1") &&
      /^[a-z0-9+/]+={0,2}$/i.test((tags.get("p") ?? "").replace(/\s/g, ""));
  });
}

export async function scanEmail(domain: string, signal: AbortSignal) {
  const [spfTxt, dmarc, ...dkimResults] = await Promise.all([
    lookupDns(domain, "TXT", signal),
    lookupDmarc(domain, signal),
    ...DKIM_SELECTORS.map((selector) => lookupDns(`${selector}._domainkey.${domain}`, "TXT", signal)),
  ]);
  const directSpf = parseSpf(spfTxt);
  const spf = { ...directSpf, recursive: directSpf.records.length === 1
    ? await estimateSpfLookups(domain, spfTxt, AbortSignal.any([signal, AbortSignal.timeout(3_000)]))
      .catch(() => null) : null };
  const dkim = Object.fromEntries(DKIM_SELECTORS.map((selector, i) => [selector, parseDkim(dkimResults[i])]));
  const found = Object.keys(dkim).filter((selector) => dkim[selector].length);
  const spfScore = spf.records.length !== 1 ? 0 : 10 +
    (spf.all === "-all" ? 20 : spf.all === "~all" ? 15 : 0) + (spf.recursive?.status === "estimated" ? 10 : 0);
  const budget = !spf.recursive || spf.recursive.status === "incomplete" ? "recursive estimate unavailable" :
    spf.recursive.status === "over-limit" ? "recursive estimate exceeds 10" : spf.recursive.count + " estimated recursive lookup term(s) (limit 10)";
  const policyScore = dmarc.policy === "reject" ? 35 : dmarc.policy === "quarantine" ? 30 : dmarc.policy === "none" ? 10 : 0;
  return {
    score: spfScore + policyScore + (dmarc.policy && dmarc.aggregateReports ? 5 : 0) + (found.length ? 20 : 0),
    findings: [
      { label: "SPF", value: spf.records.length === 1 ? `${spf.all ?? "No all mechanism"} · ${spf.lookups} direct lookup terms · ${budget}` : spf.records.length ? "Multiple SPF records" : "Not found" },
      { label: "DMARC", value: dmarc.policy ? `p=${dmarc.policy}${dmarc.inheritedFrom ? ` (inherited from ${dmarc.inheritedFrom})` : ""} · ${dmarc.aggregateReports ? "reports configured" : "no aggregate reporting"}` : "No valid policy found" },
      { label: "DKIM", value: found.length ? found.join(", ") : "Not found under the selectors checked" },
    ],
    raw: { spf, dmarc, dkim },
  };
}
