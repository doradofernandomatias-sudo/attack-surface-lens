import type { IncomingHttpHeaders } from "node:http";
import { request } from "node:https";
import { normalizeDomain } from "../validate/domain";
import { resolvePublicHost, selectAddress } from "../validate/resolve";
import type { AddressRecords } from "./dns";

const CHECKS = {
  "strict-transport-security": 25,
  "content-security-policy": 25,
  "x-frame-options": 15,
  "x-content-type-options": 15,
  "referrer-policy": 10,
  "permissions-policy": 10,
} as const;

const HSTS_MAX_AGE = /(?:^|;)\s*max-age\s*=\s*(\d+)(?=\s*(?:;|$))/i;
const FRAME_OPTIONS = /^(deny|sameorigin)(?:\s*,\s*\1)*$/i;
const POLICY_ITEM = /(?:self|"[\x20-\x21\x23-\x5b\x5d-\x7e]*(?:\\["\\][\x20-\x21\x23-\x5b\x5d-\x7e]*)*")/.source;
const POLICY_DIRECTIVE = /[a-z][a-z\d-]*=/.source + String.raw`(?:\*|\( *(?:${POLICY_ITEM}(?: +${POLICY_ITEM})*)? *\))`;
const PERMISSIONS_POLICY = new RegExp(String.raw`^${POLICY_DIRECTIVE}(?: *, *${POLICY_DIRECTIVE})*$`);

export function parseSecurityHeaders(headers: Record<string, string | string[] | undefined>) {
  const result = Object.fromEntries(Object.keys(CHECKS).map((name) => {
    const entry = headers[name];
    return [name, (Array.isArray(entry) ? entry.join(", ") : entry ?? "").trim()];
  }));
  const [firstHsts] = result["strict-transport-security"].split(",", 1);
  const hstsMaxAge = firstHsts.match(HSTS_MAX_AGE)?.[1];
  const referrer = result["referrer-policy"].toLowerCase().split(",").map((part) => part.trim()).pop() ?? "";
  const present = {
    "strict-transport-security": Number(hstsMaxAge) > 0,
    "content-security-policy": Boolean(result["content-security-policy"]),
    "x-frame-options": FRAME_OPTIONS.test(result["x-frame-options"]),
    "x-content-type-options": /^nosniff$/i.test(result["x-content-type-options"]),
    "referrer-policy": /^(no-referrer|no-referrer-when-downgrade|same-origin|origin|strict-origin|origin-when-cross-origin|strict-origin-when-cross-origin)$/.test(referrer),
    "permissions-policy": PERMISSIONS_POLICY.test(result["permissions-policy"]),
  };
  const names = Object.keys(CHECKS) as (keyof typeof CHECKS)[];
  return {
    score: names.reduce((total, name) => total + (present[name] ? CHECKS[name] : 0), 0),
    findings: names.map((label) => ({
      label,
      value: present[label] ? result[label] : result[label] ? `Not credited: ${result[label]}` : "Not set",
    })),
    headers: result,
  };
}

function readHeaders(url: URL, address: string, signal: AbortSignal) {
  return new Promise<{ status: number; headers: IncomingHttpHeaders }>((resolve, reject) => {
    const req = request({
      hostname: address,
      port: 443,
      servername: url.hostname,
      method: "GET",
      path: url.pathname + url.search,
      headers: { host: url.hostname, "user-agent": "AttackSurfaceLens/1.0", accept: "*/*" },
      agent: false,
      maxHeaderSize: 32 * 1024,
      signal,
    }, (res) => {
      resolve({ status: res.statusCode ?? 0, headers: res.headers });
      res.destroy();
    });
    req.on("error", reject);
    req.end();
  });
}

export function checkedRedirect(location: string, current: URL) {
  const next = new URL(location, current);
  if (next.protocol !== "https:" || next.port || next.username || next.password) {
    throw new Error("Redirect was blocked: only public HTTPS hosts on port 443 are allowed.");
  }
  next.hostname = normalizeDomain(next.hostname);
  next.hash = "";
  return next;
}

export async function scanHeaders(domain: string, initial: AddressRecords, signal: AbortSignal) {
  let url = new URL(`https://${domain}/`);
  let records = initial;
  for (let hop = 0; hop <= 3; hop++) {
    const { status, headers } = await readHeaders(url, selectAddress(records), signal);
    if ([301, 302, 303, 307, 308].includes(status)) {
      if (hop === 3 || !headers.location) throw new Error("Could not follow the website's redirects.");
      url = checkedRedirect(headers.location, url);
      records = await resolvePublicHost(url.hostname, signal);
      continue;
    }
    const parsed = parseSecurityHeaders(headers);
    return { score: parsed.score, findings: parsed.findings, raw: { url: url.href, status, headers: parsed.headers } };
  }
  throw new Error("Redirect limit exceeded.");
}
