import type { Grade, ModuleId, ModuleResult } from "../report";

const WEIGHTS: Record<ModuleId, number> = {
  headers: 25,
  email: 25,
  tls: 20,
  dns: 15,
  subdomains: 15,
};

export function getGrade(score: number): Grade {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 60) return "D";
  if (score >= 50) return "E";
  return "F";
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
