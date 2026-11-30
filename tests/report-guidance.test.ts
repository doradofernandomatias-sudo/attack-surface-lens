import { describe, expect, it } from "vitest";
import { createDemoReport } from "../src/lib/demo";
import { getModuleGuidance, getSubdomainNames } from "../src/lib/report-guidance";

describe("report guidance", () => {
  it("prioritizes monitoring before tightening the demo's DMARC policy", () => {
    const result = createDemoReport().modules.email;
    if (result.status !== "ok") throw new Error("Expected a working demo module");
    expect(getModuleGuidance("email", result).next).toMatch(/DMARC.*before moving to enforcement/);
  });

  it("reads subdomain names from stored and current report payloads safely", () => {
    const { raw } = createDemoReport().modules.subdomains;
    expect(getSubdomainNames(raw)).toContain("api.example.com");
    expect(getSubdomainNames({ names: ["api.example.com", null] })).toEqual(["api.example.com"]);
    expect(getSubdomainNames(null)).toEqual([]);
  });
});
