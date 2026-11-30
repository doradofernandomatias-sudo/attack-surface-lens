import { describe, expect, it } from "vitest";
import { TtlCache } from "../src/lib/cache";
import { createDemoReport } from "../src/lib/demo";
import { RateLimiter } from "../src/lib/ratelimit";
import type { ModuleResult } from "../src/lib/report";
import { getGrade, getRiskLevel, summarizeRisk } from "../src/lib/scoring";

const failed: ModuleResult = {
  status: "error", grade: null, score: null, findings: [], raw: null, error: "Source unavailable", durationMs: 10,
};

describe("scoring", () => {
  it("has deterministic A–F thresholds and inverts the weighted safety score", () => {
    expect([100, 90, 89, 80, 79, 70, 69, 60, 59, 50, 49, 0].map(getGrade))
      .toEqual(["A", "A", "B", "B", "C", "C", "D", "D", "E", "E", "F", "F"]);
    const demo = createDemoReport();
    expect(demo).toMatchObject({ demo: true, completedModules: 5, riskScore: 16 });
    expect(demo.modules.email.grade).toBe("D");
  });

  it("redistributes the weight of unavailable modules and does not invent a score if all fail", () => {
    const { modules } = createDemoReport();
    expect(summarizeRisk({ ...modules, email: failed })).toEqual({ riskScore: 8, completedModules: 4 });
    expect(summarizeRisk({ subdomains: failed, email: failed, dns: failed, headers: failed, tls: failed }))
      .toEqual({ riskScore: null, completedModules: 0 });
  });

  it("counts successful CT coverage without letting it affect the risk score", () => {
    const { modules } = createDemoReport();
    expect(modules.subdomains).toMatchObject({ status: "ok", score: null, grade: null });
    expect(summarizeRisk({ ...modules, subdomains: failed })).toEqual({ riskScore: 16, completedModules: 4 });
    expect(summarizeRisk({ subdomains: modules.subdomains, email: failed, dns: failed, headers: failed, tls: failed }))
      .toEqual({ riskScore: null, completedModules: 1 });
  });

  it("labels risk bands at their displayed thresholds", () => {
    expect([null, 0, 24, 25, 49, 50, 74, 75, 100].map(getRiskLevel)).toEqual([
      "Unavailable", "Low risk", "Low risk", "Moderate risk", "Moderate risk",
      "Elevated risk", "Elevated risk", "High risk", "High risk",
    ]);
  });
});

describe("in-memory state", () => {
  it("expires cached reports without renewing TTL on access and evicts the least recently used", () => {
    const cache = new TtlCache<string>(600_000, 2);
    cache.set("a", "one", 0);
    cache.set("b", "two", 10);
    expect(cache.get("a", 20)).toBe("one");
    cache.set("c", "three", 30);
    expect(cache.get("b", 31)).toBeUndefined();
    expect(cache.get("a", 599_999)).toBe("one");
    expect(cache.get("a", 600_000)).toBeUndefined();
  });

  it("limits individual IPs with a sliding window", () => {
    const limiter = new RateLimiter(2, 60_000);
    expect(limiter.check("a", 0)).toBe(0);
    expect(limiter.check("a", 1_000)).toBe(0);
    expect(limiter.check("a", 2_000)).toBe(58);
    expect(limiter.check("b", 2_000)).toBe(0);
    expect(limiter.check("a", 60_000)).toBe(0);
    expect(limiter.check("a", 60_100)).toBe(1);
  });
});
