import { getDomain } from "tldts";
import { lookupDns, parseTxt } from "./dns";

export const DKIM_SELECTORS = ["google", "default", "selector1", "selector2", "k1", "mail", "dkim", "s1", "s2"];

function parseTags(record: string) {
  return new Map(record.split(";").flatMap((tag) => {
    const index = tag.indexOf("=");
    return index > 0 ? [[tag.slice(0, index).trim().toLowerCase(), tag.slice(index + 1).trim()] as const] : [];
  }));
}

export function parseSpf(txt: string[]) {
  const records = txt.map(parseTxt).filter((record) => /^v=spf1(?:\s|$)/i.test(record));
  const terms = records.length === 1 ? records[0].trim().split(/\s+/).slice(1) : [];
  const all = terms.find((term) => /^[+?~-]?all$/i.test(term));
  return {
    records,
    all: all ? (all.length === 3 ? "+all" : all.toLowerCase()) : null,
    lookups: terms.filter((term) => /^[+?~-]?(?:include:|a(?:[:/]|$)|mx(?:[:/]|$)|ptr(?::|$)|exists:|redirect=)/i.test(term)).length,
  };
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
  const spf = parseSpf(spfTxt);
  const dkim = Object.fromEntries(DKIM_SELECTORS.map((selector, i) => [selector, parseDkim(dkimResults[i])]));
  const found = Object.keys(dkim).filter((selector) => dkim[selector].length);
  const spfScore = spf.records.length !== 1 ? 0 : 10 +
    (spf.all === "-all" ? 20 : spf.all === "~all" ? 15 : 0) + (spf.lookups <= 10 ? 10 : 0);
  const policyScore = dmarc.policy === "reject" ? 35 : dmarc.policy === "quarantine" ? 30 : dmarc.policy === "none" ? 10 : 0;
  return {
    score: spfScore + policyScore + (dmarc.policy && dmarc.aggregateReports ? 5 : 0) + (found.length ? 20 : 0),
    findings: [
      { label: "SPF", value: spf.records.length === 1 ? `${spf.all ?? "No all mechanism"} · ${spf.lookups} direct lookup terms` : spf.records.length ? "Multiple SPF records" : "Not found" },
      { label: "DMARC", value: dmarc.policy ? `p=${dmarc.policy}${dmarc.inheritedFrom ? ` (inherited from ${dmarc.inheritedFrom})` : ""} · ${dmarc.aggregateReports ? "reports configured" : "no aggregate reporting"}` : "No valid policy found" },
      { label: "DKIM", value: found.length ? found.join(", ") : "Not found under the selectors checked" },
    ],
    raw: { spf, dmarc, dkim },
  };
}
