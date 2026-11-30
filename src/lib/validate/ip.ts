import { isIP } from "node:net";
import ipaddr from "ipaddr.js";

export function isPublicAddress(address: string): boolean {
  const family = isIP(address);
  if (!family || address.includes("%")) return false;
  const ip = ipaddr.parse(address);
  if (ip.range() !== "unicast") return false;
  if (ip.kind() === "ipv4") return true;
  const v6 = ip as ipaddr.IPv6;
  return v6.match(ipaddr.IPv6.parse("2000::"), 3) &&
    !v6.match(ipaddr.IPv6.parse("2001::"), 23) &&
    !v6.match(ipaddr.IPv6.parse("3fff::"), 20);
}
