import type { Grade, ModuleId, ModuleResult } from "../report";

export const WEIGHTS: Record<ModuleId, number> = {
  headers: 25,
  email: 25,
  tls: 20,
  dns: 15,
  subdomains: 15,
};

export const GRADE_THRESHOLDS = [
  { grade: "F", minimum: 0 }, { grade: "E", minimum: 50 }, { grade: "D", minimum: 60 },
  { grade: "C", minimum: 70 }, { grade: "B", minimum: 80 }, { grade: "A", minimum: 90 },
] as const;

export const RISK_BANDS = [
  { label: "Low risk", minimum: 0 }, { label: "Moderate risk", minimum: 25 },
  { label: "Elevated risk", minimum: 50 }, { label: "High risk", minimum: 75 },
] as const;

export function getGrade(score: number): Grade {
  return GRADE_THRESHOLDS.findLast(({ minimum }) => score >= minimum)?.grade ?? "F";
}

export function getRiskLevel(risk: number | null) {
  return risk === null ? "Unavailable" : RISK_BANDS.findLast(({ minimum }) => risk >= minimum)?.label ?? "Unavailable";
}

export function summarizeRisk(modules: Record<ModuleId, ModuleResult>) {
  let weightedScore = 0;
  let weight = 0;
  let completedModules = 0;
  for (const id of Object.keys(WEIGHTS) as ModuleId[]) {
    const result = modules[id];
    if (result.status !== "ok") continue;
    weightedScore += result.score * WEIGHTS[id];
    weight += WEIGHTS[id];
    completedModules++;
  }
  return { riskScore: weight ? Math.round(100 - weightedScore / weight) : null, completedModules };
}
