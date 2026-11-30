import { randomUUID } from "node:crypto";
import { scanSubdomains } from "./modules/crtsh";
import { scanDns } from "./modules/dns";
import { scanEmail } from "./modules/email";
import { scanHeaders } from "./modules/headers";
import { SourceHttpError } from "./modules/source";
import { scanTls } from "./modules/tls";
import { MODULES, type ModuleId, type ModuleResult, type Report } from "./report";
import { getGrade, summarizeRisk } from "./scoring";
import { resolvePublicHost } from "./validate/resolve";

const IDS = Object.keys(MODULES) as ModuleId[];
const TIMEOUTS: Record<ModuleId, number> = { subdomains: 12_000, dns: 8_000, email: 8_000, headers: 10_000, tls: 8_000 };
type ModuleData = Pick<Extract<ModuleResult, { status: "ok" }>, "score" | "findings" | "raw">;

async function runModule(id: ModuleId, run: (signal: AbortSignal) => Promise<ModuleData>): Promise<ModuleResult> {
  const start = Date.now();
  const signal = AbortSignal.timeout(TIMEOUTS[id]);
  try {
    const data = await run(signal);
    const { score, ...details } = data;
    const rating = score === null ? { score, grade: null } : { score, grade: getGrade(score) };
    return { status: "ok", durationMs: Date.now() - start, ...details, ...rating };
  } catch (error) {
    return {
      status: "error", score: null, grade: null, findings: [], raw: null, durationMs: Date.now() - start,
      error: signal.aborted ? "The source did not respond before the timeout." :
        error instanceof SourceHttpError ? error.message :
        id === "headers" ? "The website was unreachable or returned an unsafe or invalid HTTPS redirect." :
        `${MODULES[id]} data could not be retrieved from the source.`,
    };
  }
}

export async function scan(domain: string): Promise<Report> {
  const start = Date.now();
  const addresses = await resolvePublicHost(domain, AbortSignal.timeout(5_000));
  const tasks: Record<ModuleId, (signal: AbortSignal) => Promise<ModuleData>> = {
    subdomains: (signal) => scanSubdomains(domain, signal),
    dns: (signal) => scanDns(domain, addresses, signal),
    email: (signal) => scanEmail(domain, signal),
    headers: (signal) => scanHeaders(domain, addresses, signal),
    tls: (signal) => scanTls(domain, addresses, signal),
  };
  const results = await Promise.all(IDS.map((id) => runModule(id, tasks[id])));
  const modules = Object.fromEntries(IDS.map((id, i) => [id, results[i]])) as Report["modules"];
  return {
    id: randomUUID(), domain, scannedAt: new Date(start).toISOString(), durationMs: Date.now() - start,
    ...summarizeRisk(modules), modules,
  };
}
