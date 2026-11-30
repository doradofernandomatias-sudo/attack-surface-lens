import { describe, expect, it, vi } from "vitest";
import { parseSubdomains, scanSubdomains } from "../src/lib/modules/crtsh";
import { parseDnsResponse, parseTxt, scanDns } from "../src/lib/modules/dns";
import { parseDkim, parseDmarc, parseSpf, scanEmail } from "../src/lib/modules/email";
import { headerConnectionError, parseSecurityHeaders } from "../src/lib/modules/headers";
import { parseCertificate } from "../src/lib/modules/tls";

describe("module parsers", () => {
  it("normalizes wildcard names, deduplicates, and keeps only strict subdomains", () => {
    const result = parseSubdomains([
      { name_value: "*.WWW.Example.com\nwww.example.com\nexample.com\nnotexample.com\napi.example.com" },
      { name_value: " dev.example.com. \ntls.example.com.evil.org\nfoo_bar.example.com" },
      { something_else: true },
    ], "example.com");
    expect(result).toEqual({ total: 3, names: ["api.example.com", "dev.example.com", "www.example.com"] });
    const many = parseSubdomains([{ name_value: Array.from({ length: 151 }, (_, i) => `s${i}.example.com`).join("\n") }], "example.com");
    expect(many).toMatchObject({ total: 151 });
    expect(many.names).toHaveLength(150);
    expect(() => parseSubdomains({}, "example.com")).toThrow("Invalid Certificate Transparency");
  });

  it("recovers from a crt.sh 404 using the keyless Cert Spotter source", async () => {
    const request = vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response(null, { status: 404 }))
      .mockResolvedValueOnce(Response.json([
        { dns_names: ["*.API.Example.COM", "api.example.com", "example.com", "unrelated.example.org"] },
        { dns_names: ["www.example.com", null] },
      ]));
    try {
      const result = await scanSubdomains("example.com", AbortSignal.timeout(1000));
      expect(result.raw).toEqual({ source: "Cert Spotter", total: 2, names: ["api.example.com", "www.example.com"] });
      expect(request.mock.calls.map(([url]) => String(url))).toEqual([
        "https://crt.sh/?q=%25.example.com&output=json",
        "https://api.certspotter.com/v1/issuances?domain=example.com&include_subdomains=true&expand=dns_names",
      ]);
      expect(request.mock.calls[1][1]).toMatchObject({ redirect: "error", headers: { accept: "application/json" } });
    } finally {
      request.mockRestore();
    }
  });

  it("filters each DNS type and distinguishes NXDOMAIN from resolver errors", () => {
    const response = { Status: 0, Answer: [
      { type: 5, data: "alias.example.com." }, { type: 1, data: "1.1.1.1" }, { type: 1, data: "1.1.1.1" },
      { type: 28, data: "2606:4700:4700::1111" }, { type: 15, data: "0 mail.example.com." },
      { type: 2, data: "ns.example.com." }, { type: 16, data: '"v=spf1 " "-all"' },
    ] };
    expect(parseDnsResponse(response, "A")).toEqual(["1.1.1.1"]);
    expect(parseDnsResponse(response, "AAAA")).toEqual(["2606:4700:4700::1111"]);
    expect(parseDnsResponse(response, "MX")).toEqual(["0 mail.example.com."]);
    expect(parseDnsResponse(response, "NS")).toEqual(["ns.example.com."]);
    expect(parseDnsResponse(response, "TXT").map(parseTxt)).toEqual(["v=spf1 -all"]);
    expect(parseDnsResponse({ Status: 3 }, "TXT")).toEqual([]);
    expect(() => parseDnsResponse({ Status: 2 }, "TXT")).toThrow("DNS resolver");
    expect(() => parseDnsResponse({ Status: 0, TC: true }, "A")).toThrow("DNS resolver");
  });

  it("extracts SPF qualifiers and direct lookups, without recursively resolving includes", () => {
    expect(parseSpf(['"v=spf1 include:_spf.example.com " "mx a/24 ip4:192.0.2.1 -all"']))
      .toMatchObject({ all: "-all", lookups: 3 });
    expect(parseSpf(["v=spf1 all"])).toMatchObject({ all: "+all", lookups: 0 });
    expect(parseSpf(["v=spf1 -all", "v=spf1 ~all"])).toMatchObject({ all: null, lookups: 0 });
  });

  it("labels a standalone null MX without changing the raw record", async () => {
    const fixture = vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => Response.json({
      Status: 0, Answer: new URL(String(url)).searchParams.get("type") === "MX" ? [{ type: 15, data: "0 ." }] : [],
    }));
    try {
      expect(await scanDns("example.com", { A: ["1.1.1.1"], AAAA: [] }, AbortSignal.timeout(1000))).toMatchObject({
        findings: expect.arrayContaining([{ label: "MX", value: "Null MX · accepts no mail" }]),
        raw: { MX: ["0 ."] },
      });
    } finally {
      fixture.mockRestore();
    }
  });

  it.each([
    ["v=spf1 mx a exists:check.example.com -all", 5, "estimated", 40],
    ["v=spf1 " + "mx ".repeat(10) + "-all", 11, "over-limit", 30],
    ["v=spf1 include:example.com -all", 3, "incomplete", 30],
  ])("estimates nested SPF lookups with a hard cap and loop guard: %s", async (record, count, status, score) => {
    const records: Record<string, string> = {
      "example.com": "v=spf1 include:_spf.example.com -all redirect=unused.example.com",
      "_spf.example.com": "v=spf1 redirect=_nested.example.com",
      "_nested.example.com": record,
    };
    const fixture = vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => {
      const name = new URL(String(url)).searchParams.get("name") ?? "";
      return Response.json({ Status: 0, Answer: records[name] ? [{ type: 16, data: records[name] }] : [] });
    });
    try {
      expect(await scanEmail("example.com", AbortSignal.timeout(1000))).toMatchObject({ score, raw: { spf: { recursive: { count, status } } } });
      expect(fixture.mock.calls.some(([url]) => String(url).includes("unused.example.com"))).toBe(false);
      expect(fixture.mock.calls.filter(([url]) => new URL(String(url)).searchParams.get("name") === "example.com")).toHaveLength(1);
    } finally {
      fixture.mockRestore();
    }
  });

  it("parses a DMARC policy and rejects duplicate records", () => {
    expect(parseDmarc(['"v=DMARC1; P=Quarantine; rua=mailto:dmarc@example.com"']))
      .toMatchObject({ policy: "quarantine", aggregateReports: true });
    expect(parseDmarc(["v=DMARC1; p=reject", "v=DMARC1; p=none"]).policy).toBeNull();
    expect(parseDmarc(["v=DMARC1; p=maybe"]).policy).toBeNull();
  });

  it.each([false, true])("uses monitoring for invalid DMARC policies only with a valid rua URI (inherited: %s)", (inherited) => {
    expect(parseDmarc(["v=DMARC1; p=unknown; rua=bad, mailto:dmarc@example.com!10m"], inherited))
      .toMatchObject({ policy: "none", aggregateReports: true });
    expect(parseDmarc(["v=DMARC1; p=reject; sp=unknown; rua=mailto:dmarc@example.com"], inherited))
      .toMatchObject({ policy: "none", aggregateReports: true });
    expect(parseDmarc(["v=DMARC1; p=unknown; rua=bad, mailto:not-an-address, mailto:dmarc@example.com!bad"], inherited))
      .toMatchObject({ policy: null, aggregateReports: false });
  });

  it("credits only non-revoked DKIM keys and accepts split quoted values", () => {
    expect(parseDkim(['"v=DKIM1; p=QU" "JDRA=="', "v=DKIM1; p=", "v=other; p=QUJD", "v=spf1 -all"]))
      .toEqual(["v=DKIM1; p=QUJDRA=="]);
  });

  it("awards weighted HTTP header points and rejects disabled directives", () => {
    const values = {
      "strict-transport-security": "max-age=31536000; includeSubDomains",
      "content-security-policy": "default-src 'self'",
      "x-frame-options": "DENY",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer, strict-origin",
      "permissions-policy": "geolocation=()",
    };
    expect(parseSecurityHeaders(values).score).toBe(100);
    expect(parseSecurityHeaders({ ...values, "strict-transport-security": "max-age=0", "x-frame-options": "ALLOWALL",
      "referrer-policy": "unsafe-url" }).score).toBe(50);
    expect(parseSecurityHeaders({}).score).toBe(0);
  });

  it("credits identical X-Frame-Options values, including joined duplicates", () => {
    expect(parseSecurityHeaders({ "x-frame-options": "SAMEORIGIN, SAMEORIGIN" }).score).toBe(15);
    expect(parseSecurityHeaders({ "x-frame-options": ["DENY", "deny"] }).score).toBe(15);
    expect(parseSecurityHeaders({ "x-frame-options": "DENY, invalid" }).score).toBe(0);
  });

  it.each([
    ["CERT_HAS_EXPIRED", "The HTTPS certificate has expired."],
    ["ERR_TLS_CERT_ALTNAME_INVALID", "The HTTPS certificate could not be verified."],
    ["ECONNRESET", "The HTTPS connection failed before a response was received."],
  ])("reports a meaningful HTTPS error for %s", (code, message) => {
    expect(headerConnectionError(Object.assign(new Error(), { code })).message).toBe(message);
  });

  it("credits Permissions-Policy allowlists only with valid syntax", () => {
    expect(parseSecurityHeaders({ "permissions-policy": 'geolocation=(self "https://example.com"), camera=(), fullscreen=*' }).score).toBe(10);
    expect(parseSecurityHeaders({ "permissions-policy": 'geolocation=self, camera="https://example.com:8443", microphone=("https://*.example.com" "https://[2001:db8::1]")' }).score).toBe(10);
    const invalid = String.raw`geolocation=("https://example.com\ https://other.example")`;
    expect(parseSecurityHeaders({ "permissions-policy": invalid })).toMatchObject({
      score: 0, findings: expect.arrayContaining([{ label: "permissions-policy", value: "Not credited: " + invalid }]),
    });
    expect(parseSecurityHeaders({ "permissions-policy": "geolocation=(self" }).score).toBe(0);
    expect(parseSecurityHeaders({ "permissions-policy": "geolocation=self," }).score).toBe(0);
  });

  it("credits quoted wildcard hosts and ports in Permissions-Policy", () => {
    expect(parseSecurityHeaders({ "permissions-policy": 'geolocation=("https://example.com:*" "https://*.example.net:*")' }).score).toBe(10);
  });

  it.each(["self", "*", "not-an-origin", "https://example.com/path", "https://user@example.com"])(
    "does not credit %s as a quoted Permissions-Policy origin", (value) => {
      expect(parseSecurityHeaders({ "permissions-policy": 'geolocation="' + value + '"' }).score).toBe(0);
      expect(parseSecurityHeaders({ "permissions-policy": 'geolocation=(self "' + value + '")' }).score).toBe(0);
    },
  );

  it("rejects a near-limit malformed Permissions-Policy without backtracking", () => {
    const value = "geolocation=(self" + " ".repeat(30_000) + ' "invalid\\ escape")';
    const start = performance.now();
    expect(parseSecurityHeaders({ "permissions-policy": value }).score).toBe(0);
    expect(performance.now() - start).toBeLessThan(250);
  });

  it("scores only the first value of a duplicated HSTS header and preserves the raw header", () => {
    const joined = "max-age=31536000,max-age=0";
    expect(parseSecurityHeaders({ "strict-transport-security": joined })).toMatchObject({
      score: 25, headers: { "strict-transport-security": joined },
    });
    expect(parseSecurityHeaders({ "strict-transport-security": ["max-age=0", "max-age=31536000"] }).score).toBe(0);
  });

  it("credits a valid first HSTS value even when a duplicate is malformed", () => {
    expect(parseSecurityHeaders({ "strict-transport-security": "max-age=31536000, foo" }).score).toBe(25);
    expect(parseSecurityHeaders({ "strict-transport-security": "foo, max-age=31536000" }).score).toBe(0);
  });

  it("reports trust, dates, and days remaining without treating expired or untrusted certs as healthy", () => {
    const cert = {
      issuer: { O: "Example CA" }, subject: { CN: "example.com" },
      valid_from: "Jan 1 00:00:00 2030 GMT", valid_to: "Feb 1 00:00:00 2030 GMT",
      subjectaltname: "DNS:example.com",
    };
    const now = Date.UTC(2030, 0, 15, 12);
    expect(parseCertificate(cert, true, now)).toMatchObject({
      score: 80, raw: { daysRemaining: 16, authorized: true, subjectAltName: "DNS:example.com" },
    });
    expect(parseCertificate(cert, false, now).score).toBe(0);
    expect(parseCertificate(cert, true, Date.UTC(2030, 1, 1)).score).toBe(0);
    expect(() => parseCertificate({ ...cert, valid_to: "bad date" }, true, now)).toThrow("validity dates");
  });
});

describe("DMARC policy discovery", () => {
  it.each([
    ["v=DMARC1; p=reject; sp=quarantine", "quarantine", 30, "no aggregate reporting"],
    ["v=DMARC1; p=reject", "reject", 35, "no aggregate reporting"],
    ["v=DMARC1; p=reject; sp=unknown; rua=mailto:dmarc@example.co.uk", "none", 15, "reports configured"],
  ])("inherits the effective policy from %s when the subdomain has no DMARC record", async (record, policy, score, reporting) => {
    const fetchFixture = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const name = new URL(String(input)).searchParams.get("name");
      return Response.json({ Status: 0, Answer: name === "_dmarc.example.co.uk" ? [{ type: 16, data: record }] : [] });
    });
    try {
      const result = await scanEmail("shop.eu.example.co.uk", AbortSignal.timeout(1000));
      expect(result).toMatchObject({
        score, raw: { dmarc: { policy, inheritedFrom: "example.co.uk" } },
      });
      expect(result.findings).toContainEqual({
        label: "DMARC", value: `p=${policy} (inherited from example.co.uk) · ${reporting}`,
      });
      expect(fetchFixture.mock.calls.map(([input]) => new URL(String(input)).searchParams.get("name")))
        .not.toContain("_dmarc.eu.example.co.uk");
    } finally {
      fetchFixture.mockRestore();
    }
  });

  it("does not query the organizational domain when the subdomain publishes its own DMARC record", async () => {
    const fetchFixture = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const name = new URL(String(input)).searchParams.get("name");
      return Response.json({ Status: 0, Answer: name === "_dmarc.shop.example.co.uk" ?
        [{ type: 16, data: "v=DMARC1; p=none; sp=reject" }] : [] });
    });
    try {
      const result = await scanEmail("shop.example.co.uk", AbortSignal.timeout(1000));
      expect(result).toMatchObject({ score: 10, raw: { dmarc: { policy: "none", inheritedFrom: undefined } } });
      expect(fetchFixture.mock.calls.map(([input]) => new URL(String(input)).searchParams.get("name")))
        .not.toContain("_dmarc.example.co.uk");
    } finally {
      fetchFixture.mockRestore();
    }
  });
});
