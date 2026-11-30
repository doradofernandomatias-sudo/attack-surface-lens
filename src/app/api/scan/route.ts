import { isIP } from "node:net";
import { TtlCache } from "../../../lib/cache";
import { RateLimiter } from "../../../lib/ratelimit";
import type { Report } from "../../../lib/report";
import { scan } from "../../../lib/scan";
import { DomainError, normalizeDomain } from "../../../lib/validate/domain";

export const runtime = "nodejs";
export const maxDuration = 25;

const cache = new TtlCache<Report>(10 * 60_000, 100);
const limiter = new RateLimiter(10, 60_000);

async function readDomain(request: Request) {
  const reader = request.body?.getReader();
  if (!reader) throw new DomainError("Provide a domain name.");
  const decoder = new TextDecoder();
  let bytes = 0;
  let body = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > 4_096) throw new DomainError("Request is too large.");
      body += decoder.decode(value, { stream: true });
    }
    const payload: unknown = JSON.parse(body + decoder.decode());
    if (!payload || typeof payload !== "object" || !("domain" in payload) || typeof payload.domain !== "string") {
      throw new DomainError("Provide a domain name.");
    }
    return normalizeDomain(payload.domain);
  } finally {
    await reader.cancel().catch(() => {});
  }
}

const NO_STORE_HEADERS = { "Cache-Control": "no-store" };

function jsonResponse(body: unknown, init?: ResponseInit) {
  const headers = new Headers(init?.headers);
  for (const [key, value] of Object.entries(NO_STORE_HEADERS)) headers.set(key, value);
  return Response.json(body, { ...init, headers });
}

function getClientIp(request: Request) {
  if (!process.env.VERCEL) return "unknown";
  const first = request.headers.get("x-vercel-forwarded-for")?.split(",")[0]?.trim();
  return first && isIP(first) ? first : "unknown";
}

export async function POST(request: Request) {
  const retryAfter = limiter.check(getClientIp(request));
  if (retryAfter) {
    return jsonResponse({ error: "Too many requests. Please try again shortly." },
      { status: 429, headers: { "Retry-After": String(retryAfter) } });
  }

  let domain: string;
  try {
    domain = await readDomain(request);
  } catch (error) {
    return jsonResponse({ error: error instanceof DomainError ? error.message : "Send a JSON object with a domain field." }, { status: 400 });
  }

  const cached = cache.get(domain);
  if (cached) return jsonResponse(cached);
  try {
    const report = await scan(domain);
    if (report.completedModules) cache.set(domain, report);
    return jsonResponse(report);
  } catch (error) {
    if (error instanceof DomainError) return jsonResponse({ error: error.message }, { status: 422 });
    return jsonResponse({ error: "Public DNS resolution failed. No direct checks were attempted." }, { status: 502 });
  }
}
