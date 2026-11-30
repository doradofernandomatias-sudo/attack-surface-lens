import { isIP } from "node:net";
import { lookupDns, type AddressRecords } from "../modules/dns";
import { DomainError, normalizeDomain } from "./domain";
import { isPublicAddress } from "./ip";

export function vetAddresses(records: AddressRecords): AddressRecords {
  const { A, AAAA } = records;
  if (!A.length && !AAAA.length) throw new DomainError("The hostname has no public A or AAAA records.");
  if (A.some((ip) => isIP(ip) !== 4 || !isPublicAddress(ip)) ||
      AAAA.some((ip) => isIP(ip) !== 6 || !isPublicAddress(ip))) {
    throw new DomainError("The hostname resolves to a private, reserved, or invalid address.");
  }
  return records;
}

export async function resolvePublicHost(domain: string, signal: AbortSignal) {
  const hostname = normalizeDomain(domain);
  const [A, AAAA] = await Promise.all([lookupDns(hostname, "A", signal), lookupDns(hostname, "AAAA", signal)]);
  return vetAddresses({ A, AAAA });
}

export function selectAddress(records: AddressRecords) {
  return records.A[0] ?? records.AAAA[0];
}
