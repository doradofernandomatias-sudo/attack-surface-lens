import type { IncomingHttpHeaders } from "node:http";
import { request } from "node:https";
import { DomainError, normalizeDomain } from "../validate/domain";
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
const CERTIFICATE_CODES = /^(?:CERT_|ERR_TLS_CERT_|DEPTH_ZERO_SELF_SIGNED_CERT$|SELF_SIGNED_CERT_IN_CHAIN$|UNABLE_TO_(?:VERIFY_LEAF_SIGNATURE|GET_ISSUER_CERT(?:_LOCALLY)?)$)/;
const POLICY_ORIGIN = /^[a-z][a-z\d+.-]*:\/\/(?:\[[a-f\d:.]+\]|(?:\*\.)?[a-z\d](?:[a-z\d.-]*[a-z\d])?\.?)(?::\d+)?$/i;

function isPolicyOrigin(value: string) {
  if (!POLICY_ORIGIN.test(value)) return false;
  const url = URL.parse(value);
  return Boolean(url && url.origin !== "null");
}

function validPermissionsPolicy(policy: string) {
  let i = 0;
  const key = /[a-z][a-z\d-]*=/y;
  const token = /(?:self|\*)/y;

  function consume(pattern: RegExp) {
    pattern.lastIndex = i;
    if (!pattern.test(policy)) return false;
    i = pattern.lastIndex;
    return true;
  }

  function skipSpaces() {
    const start = i;
    while (policy[i] === " ") i++;
    return i !== start;
  }

  function consumeItem() {
    if (policy[i] !== '"') return consume(token);
    const start = ++i;
    while (i < policy.length) {
      const code = policy.charCodeAt(i++);
      if (code === 0x22) return isPolicyOrigin(policy.slice(start, i - 1));
      if (code === 0x5c || code < 0x20 || code > 0x7e) return false;
    }
    return false;
  }

  do {
    skipSpaces();
    if (!consume(key)) return false;
    if (policy[i] === "(") {
      i++;
      skipSpaces();
      while (policy[i] !== ")") {
        if (!consumeItem()) return false;
        if (!skipSpaces() && policy[i] !== ")") return false;
      }
      i++;
    } else if (!consumeItem()) return false;
    skipSpaces();
    if (i === policy.length) return true;
  } while (policy[i++] === ",");
  return false;
}

export class HeadersError extends Error {}

export function headerConnectionError(error: unknown) {
  const code = error instanceof Error && "code" in error && typeof error.code === "string" ? error.code : "";
  if (code === "CERT_HAS_EXPIRED") return new HeadersError("The HTTPS certificate has expired.");
  if (CERTIFICATE_CODES.test(code)) return new HeadersError("The HTTPS certificate could not be verified.");
  return new HeadersError("The HTTPS connection failed before a response was received.");
}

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
    "permissions-policy": validPermissionsPolicy(result["permissions-policy"]),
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
    const { status, headers } = await readHeaders(url, selectAddress(records), signal).catch((error: unknown) => {
      throw headerConnectionError(error);
    });
    if ([301, 302, 303, 307, 308].includes(status)) {
      if (hop === 3) throw new HeadersError("The HTTPS redirect limit was reached.");
      if (!headers.location) throw new HeadersError("The HTTPS redirect did not include a destination.");
      try {
        url = checkedRedirect(headers.location, url);
      } catch {
        throw new HeadersError("Redirect blocked: only valid public HTTPS destinations on port 443 are allowed.");
      }
      try {
        records = await resolvePublicHost(url.hostname, signal);
      } catch (error) {
        throw new HeadersError(error instanceof DomainError ? "Redirect blocked: the destination did not resolve to vetted public addresses."
          : "The HTTPS redirect destination could not be resolved.");
      }
      continue;
    }
    const parsed = parseSecurityHeaders(headers);
    return { score: parsed.score, findings: [
      { label: "Graded endpoint", value: `${url.href} (HTTP ${status}${hop ? `, after ${hop} redirect${hop === 1 ? "" : "s"}` : ""})` },
      ...parsed.findings,
    ], raw: { url: url.href, status, headers: parsed.headers } };
  }
  throw new HeadersError("The HTTPS redirect limit was reached.");
}
