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

export async function POST(request: Request) {
  const forwardedIp = process.env.VERCEL ? request.headers.get("x-vercel-forwarded-for")?.trim() : undefined;
  const retryAfter = limiter.check(forwardedIp && isIP(forwardedIp) ? forwardedIp : "unknown");
  if (retryAfter) {
    return Response.json({ error: "Too many requests. Please try again shortly." },
      { status: 429, headers: { "Retry-After": String(retryAfter) } });
  }

  let domain: string;
  try {
    domain = await readDomain(request);
  } catch (error) {
    return Response.json({ error: error instanceof DomainError ? error.message : "Send a JSON object with a domain field." }, { status: 400 });
  }

  const cached = cache.get(domain);
  if (cached) return Response.json(cached);
  try {
    const report = await scan(domain);
    if (report.completedModules) cache.set(domain, report);
    return Response.json(report);
  } catch (error) {
    if (error instanceof DomainError) return Response.json({ error: error.message }, { status: 422 });
    return Response.json({ error: "Public DNS resolution failed. No direct checks were attempted." }, { status: 502 });
  }
}
