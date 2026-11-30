import type { ModuleId, ModuleResult } from "./report";

function fields(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

export function getSubdomainNames(raw: unknown): string[] {
  const { names } = fields(raw);
  return Array.isArray(names) ? names.filter((name): name is string => typeof name === "string") : [];
}

export function getModuleGuidance(id: ModuleId, result: Extract<ModuleResult, { status: "ok" }>) {
  const raw = fields(result.raw);
  switch (id) {
    case "subdomains":
      return result.score < 100
        ? { reason: "More public certificate names lower the exposure grade; they are not vulnerabilities.",
          next: "Review the listed names and retire any DNS records you no longer need." }
        : { reason: "No subdomains were returned by the source.",
          next: "Compare with your inventory; Certificate Transparency is not exhaustive." };
    case "dns":
      return result.score < 100
        ? { reason: "The hostname resolved publicly, but no NS records were returned for this exact name.",
          next: "Check delegation if this hostname is meant to be a separate DNS zone." }
        : { reason: "The hostname resolved publicly and NS records were present.",
          next: "Review the DNS answers against your intended configuration." };
    case "email": {
      const dmarc = fields(raw.dmarc);
      const spf = fields(raw.spf);
      const foundDkim = Object.values(fields(raw.dkim)).some((values) => Array.isArray(values) && values.length > 0);
      const reason = "The grade combines the SPF policy and lookup count, DMARC enforcement and reporting, and DKIM keys found.";
      if (!dmarc.policy || dmarc.policy === "none") return { reason,
        next: "Start with DMARC: review aggregate reports and confirm legitimate senders before moving to enforcement." };
      if (spf.all !== "-all" || (typeof spf.lookups === "number" && spf.lookups > 10)) return { reason,
        next: "Review SPF: inventory authorized senders and check the lookup budget before tightening the policy." };
      if (!foundDkim) return { reason,
        next: "Confirm DKIM signing and the active selector with your mail provider; discovery only covers common selectors." };
      return { reason, next: dmarc.aggregateReports ? "Keep monitoring aggregate reports for changes in sending behavior." :
        "Consider enabling DMARC aggregate reports to monitor your authorized senders." };
    }
    case "headers": {
      const missing = result.findings.filter(({ value }) => value === "Not set" || value.startsWith("Not credited:"));
      return { reason: "Each credited browser security header adds points; this is not a full policy audit.",
        next: missing.length ? `Review ${missing[0].label} first, then check the other uncredited headers.` :
          "Review the policy values for your application; presence alone does not establish effectiveness." };
    }
    case "tls":
      return { reason: "The grade depends on certificate trust and how close the certificate is to expiry.",
        next: raw.authorized === false ? "Check the certificate chain, hostname, and expiry first." :
          result.score < 100 ? "Check automatic renewal before the certificate expires." : "Keep certificate renewal monitoring in place." };
  }
}
