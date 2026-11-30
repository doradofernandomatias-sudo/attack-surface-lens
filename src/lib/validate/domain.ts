import { isIP } from "node:net";
import { domainToASCII } from "node:url";
import { parse } from "tldts";

export class DomainError extends Error {}

export function normalizeDomain(input: string): string {
  const candidate = input.trim().toLowerCase().replace(/\.$/, "");
  if (!candidate || isIP(candidate) || /[^\p{L}\p{M}\p{N}.\-]/u.test(candidate)) {
    throw new DomainError("Enter a public domain name without a URL, port, or IP address.");
  }
  const domain = domainToASCII(candidate);
  if (domain.length > 253) throw new DomainError("The hostname must be 253 characters or fewer.");
  const labels = domain.split(".");
  const suffix = parse(domain);
  if (isIP(domain) || !suffix.isIcann || !suffix.domain ||
      !labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
    throw new DomainError("Enter a valid hostname under a public domain suffix.");
  }
  return domain;
}
