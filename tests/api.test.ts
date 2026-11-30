import { afterEach, describe, expect, it, vi } from "vitest";
import { POST } from "../src/app/api/scan/route";
import { scanHeaders } from "../src/lib/modules/headers";
import { scanTls } from "../src/lib/modules/tls";

vi.mock("../src/lib/modules/headers", async (importOriginal) => ({
  ...await importOriginal<typeof import("../src/lib/modules/headers")>(),
  scanHeaders: vi.fn(async () => ({ score: 100, findings: [], raw: {} })),
}));
vi.mock("../src/lib/modules/tls", () => ({
  scanTls: vi.fn(async () => ({ score: 100, findings: [], raw: {} })),
}));

function request(domain: string, ip: string) {
  return new Request("http://localhost:3000/api/scan", {
    method: "POST",
    headers: { "content-type": "application/json", "x-vercel-forwarded-for": ip },
    body: JSON.stringify({ domain }),
  });
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe("scan API", () => {
  it("blocks mixed public and private answers before opening any website connection", async () => {
    vi.stubEnv("VERCEL", "1");
    const fetchFixture = vi.fn(async (url: URL) => Response.json({
      Status: 0, Answer: url.searchParams.get("type") === "A" ?
        [{ type: 1, data: "1.1.1.1" }, { type: 1, data: "10.0.0.7" }] : [],
    }));
    vi.stubGlobal("fetch", fetchFixture);
    const response = await POST(request("private.example.com", "192.0.2.1"));
    expect(response.status).toBe(422);
    expect(await response.json()).toMatchObject({ error: expect.stringContaining("private, reserved, or invalid") });
    expect(fetchFixture).toHaveBeenCalledTimes(2);
    expect(scanHeaders).not.toHaveBeenCalled();
    expect(scanTls).not.toHaveBeenCalled();
  });

  it("keeps successful modules if CT fails and caches the report by normalized domain", async () => {
    vi.stubEnv("VERCEL", "1");
    const fetchFixture = vi.fn(async (url: URL) => {
      if (url.hostname === "crt.sh") return new Response("Unavailable", { status: 502 });
      const type = url.searchParams.get("type");
      return Response.json({ Status: 0, Answer: type === "A" ? [{ type: 1, data: "1.1.1.1" }] : [] });
    });
    vi.stubGlobal("fetch", fetchFixture);
    const response = await POST(request("EXAMPLE.COM.", "192.0.2.2"));
    expect(response.status).toBe(200);
    const report = await response.json();
    expect(report).toMatchObject({ domain: "example.com", completedModules: 4, modules: {
      subdomains: { status: "error", error: "Source returned HTTP 502." },
      dns: { status: "ok" }, email: { status: "ok" }, headers: { status: "ok" }, tls: { status: "ok" },
    } });
    expect(scanHeaders).toHaveBeenCalledWith("example.com", { A: ["1.1.1.1"], AAAA: [] }, expect.any(AbortSignal));
    expect(scanTls).toHaveBeenCalledWith("example.com", { A: ["1.1.1.1"], AAAA: [] }, expect.any(AbortSignal));
    const calls = fetchFixture.mock.calls.length;
    expect(await (await POST(request("example.com", "192.0.2.2"))).json()).toEqual(report);
    expect(fetchFixture).toHaveBeenCalledTimes(calls);
  });

  it("rejects the eleventh request per IP, without blocking other Vercel clients", async () => {
    vi.stubEnv("VERCEL", "1");
    for (let i = 0; i < 10; i++) expect((await POST(request("localhost", "192.0.2.3"))).status).toBe(400);
    const limited = await POST(request("localhost", "192.0.2.3"));
    expect(limited.status).toBe(429);
    expect(Number(limited.headers.get("retry-after"))).toBeGreaterThan(0);
    expect((await POST(request("localhost", "192.0.2.4"))).status).toBe(400);
  });
});
