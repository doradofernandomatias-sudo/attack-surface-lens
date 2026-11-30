import { describe, expect, it } from "vitest";
import { checkedRedirect } from "../src/lib/modules/headers";
import { normalizeDomain } from "../src/lib/validate/domain";
import { isPublicAddress } from "../src/lib/validate/ip";
import { vetAddresses } from "../src/lib/validate/resolve";

describe("SSRF validation", () => {
  it("normalizes public domains, including IDNs and trailing root dots", () => {
    expect(normalizeDomain(" WWW.Example.COM. ")).toBe("www.example.com");
    expect(normalizeDomain("bücher.de")).toBe("xn--bcher-kva.de");
  });

  it("rejects a 255-character hostname rather than changing its target", () => {
    const hostname = (lastLabelLength: number) =>
      ["a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(lastLabelLength), "example", "com"].join(".");
    expect(hostname(51)).toHaveLength(255);
    expect(() => normalizeDomain(hostname(51))).toThrow("The hostname must be 253 characters or fewer.");
    expect(normalizeDomain(hostname(49) + ".")).toBe(hostname(49));
  });

  it.each(["localhost", "test.local", "foo.internal", "com", "1.2.3.4", "127.1", "0x7f000001", "[::1]",
    "::ffff:127.0.0.1", "https://example.com", "example.com:443", "x@example.com", "example.com/path",
    "example%2ecom", "-test.com", "foo..com", `${"x".repeat(64)}.com`])("rejects %s", (domain) => {
    expect(() => normalizeDomain(domain)).toThrow();
  });

  it.each(["0.0.0.0", "10.1.2.3", "100.64.0.1", "127.0.0.1", "169.254.169.254", "172.16.0.1",
    "192.168.1.1", "192.0.2.1", "198.18.0.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
    "::", "::1", "::ffff:127.0.0.1", "::ffff:8.8.8.8", "64:ff9b::7f00:1", "fe80::1%lo",
    "fc00::1", "ff02::1", "2001:db8::1", "2002:7f00:1::", "3fff::1", "not-an-address"])("blocks %s", (address) => {
    expect(isPublicAddress(address)).toBe(false);
  });

  it("requires at least one address and rejects mixed public/private or wrongly typed records", () => {
    expect(vetAddresses({ A: ["1.1.1.1"], AAAA: ["2606:4700:4700::1111"] })).toMatchObject({ A: ["1.1.1.1"] });
    expect(() => vetAddresses({ A: [], AAAA: [] })).toThrow("no public");
    expect(() => vetAddresses({ A: ["1.1.1.1", "127.0.0.1"], AAAA: [] })).toThrow("private");
    expect(() => vetAddresses({ A: ["1.1.1.1"], AAAA: ["fc00::1"] })).toThrow("private");
    expect(() => vetAddresses({ A: [], AAAA: ["1.1.1.1"] })).toThrow("invalid");
  });

  it("permits only credential-free redirects to public HTTPS hostnames on port 443", () => {
    const from = new URL("https://example.com/");
    expect(checkedRedirect("/next#fragment", from).href).toBe("https://example.com/next");
    expect(checkedRedirect("//www.example.org:443/", from).hostname).toBe("www.example.org");
    for (const location of ["http://example.com", "//example.com:444", "//user:pass@example.com", "//127.1/", "//[::1]/", "//localhost/"]) {
      expect(() => checkedRedirect(location, from)).toThrow();
    }
  });
});
