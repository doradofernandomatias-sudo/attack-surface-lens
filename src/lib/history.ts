import { MODULES, type ModuleResult, type Report } from "./report";

export const HISTORY_LIMIT = 25;
const GRADES = ["A", "B", "C", "D", "E", "F"];

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isNumber(value: unknown, max = Infinity): value is number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= max;
}

function isModuleResult(value: unknown, informational: boolean): value is ModuleResult {
  if (!isRecord(value) || !isNumber(value.durationMs) || !Array.isArray(value.findings) || !("raw" in value)) return false;
  if (value.status === "error") {
    return typeof value.error === "string" && value.score === null && value.grade === null &&
      value.raw === null && !value.findings.length;
  }
  const scored = isNumber(value.score, 100) && typeof value.grade === "string" && GRADES.includes(value.grade);
  return value.status === "ok" && (scored || (informational && value.score === null && value.grade === null)) &&
    value.findings.every((finding: unknown) =>
      isRecord(finding) && typeof finding.label === "string" && typeof finding.value === "string");
}

export function isReport(value: unknown): value is Report {
  if (!isRecord(value)) return false;
  const { id, domain, scannedAt, durationMs, riskScore, completedModules, modules, demo } = value;
  const ids = Object.keys(MODULES);
  return typeof id === "string" && !!id && typeof domain === "string" && !!domain &&
    typeof scannedAt === "string" && Number.isFinite(Date.parse(scannedAt)) &&
    isNumber(durationMs) && (riskScore === null || isNumber(riskScore, 100)) &&
    isNumber(completedModules, ids.length) && Number.isInteger(completedModules) &&
    (demo === undefined || demo === true) && isRecord(modules) && ids.every((key) => isModuleResult(modules[key], key === "subdomains"));
}

export function limitHistory(entries: Report[]) {
  const seen = new Set<string>();
  const result: Report[] = [];
  for (const entry of entries) {
    if (seen.has(entry.id)) continue;
    seen.add(entry.id);
    result.push(entry);
    if (result.length === HISTORY_LIMIT) break;
  }
  return result;
}

export function getHistory(snapshot: string): Report[] {
  try {
    const entries: unknown = JSON.parse(snapshot);
    return Array.isArray(entries) ? limitHistory(entries.filter(isReport)) : [];
  } catch {
    return [];
  }
}
