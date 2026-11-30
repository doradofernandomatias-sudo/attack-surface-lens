import { describe, expect, it } from "vitest";
import { createDemoReport } from "../src/lib/demo";
import { getHistory, HISTORY_LIMIT, limitHistory } from "../src/lib/history";

describe("stored reports", () => {
  it("drops malformed module results without replacing valid entries", () => {
    const report = createDemoReport();
    const invalid = { ...report, id: "broken", modules: { ...report.modules, dns: { status: "ok", grade: "A" } } };
    const invalidFinding = { ...report, id: "broken-finding", modules: {
      ...report.modules, dns: { ...report.modules.dns, findings: [{ label: "NS" }] },
    } };
    expect(getHistory(JSON.stringify([invalid, report, invalidFinding]))).toEqual([report]);
    expect(getHistory("{broken")).toEqual([]);
  });

  it("keeps the latest 25 distinct reports during reads, saves and undo merges", () => {
    const report = createDemoReport();
    const entries = Array.from({ length: 35 }, (_, i) => ({ ...report, id: String(i) }));
    const latest = { ...report, id: entries[2].id, riskScore: 80 };
    expect(getHistory(JSON.stringify(entries))).toEqual(entries.slice(0, HISTORY_LIMIT));
    expect(limitHistory([latest, ...entries])).toEqual([latest, ...entries.filter(({ id }) => id !== latest.id).slice(0, 24)]);
  });
});
