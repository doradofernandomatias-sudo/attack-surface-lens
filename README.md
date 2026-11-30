# Attack Surface Lens

Inspect the public security posture of a domain in one report. Attack Surface Lens combines public DNS and Certificate Transparency with limited HTTPS and TLS checks. It does not scan ports or test for exploits.

[![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2Fdoradofernandomatias-sudo%2Fattack-surface-lens)

## Try it

Enter a domain such as `github.com` and select **Scan domain**. Use **Cargar escaneo de ejemplo (Demo)** to open a complete simulated report instantly without making requests. Reopen or delete previous reports from **Scan history**, or download the current report with **Export JSON**.

| Module | What the report shows |
| --- | --- |
| Subdomains | Public certificate names from crt.sh or the Cert Spotter fallback |
| DNS records | Cloudflare DNS-over-HTTPS answers for A, AAAA, MX, NS, and TXT |
| Email security | SPF, DMARC, and DKIM records found under common selectors |
| HTTP security headers | HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy |
| TLS certificate | Issuer, trust, expiry, days remaining, and alternate names |

A module's **A–F grade** reflects the signals it checked. The **0–100 risk score** is the inverse of the weighted security score: higher means more risk. Unavailable modules show errors and are excluded from the calculation. An incomplete report is explicitly marked.

### Screenshots

![Domain input and module overview](docs/dashboard.png)

| Demo report | Live report |
| --- | --- |
| [![Demo report](docs/demo-report.png)](docs/demo-report.png) | [![Live report for github.com](docs/live-report.png)](docs/live-report.png) |

## Run locally

Use Node.js 24 (the CI version) and npm:

```sh
npm ci
npm run dev
```

Open [http://localhost:3000](http://localhost:3000). No environment variables, API keys, or database setup are required. To run the same quality checks as CI:

```sh
npm run lint
npm test
npm run build
```

## Deploy

Select **Deploy with Vercel**, or import this repository as a Next.js project in Vercel. Use the defaults; the app is designed for the Hobby plan. Server checks use the Node.js runtime.

## Limitations

- Certificate Transparency data does not prove hosts are live. Subdomains are informational and do not contribute to the risk score. If crt.sh fails or is slow, the keyless Cert Spotter fallback checks the first page of unexpired certificate issuances and can return fewer names. No requests are sent to discovered subdomains.
- DKIM selector discovery is best effort. The SPF check estimates the recursive lookup budget by following static `include` and `redirect` targets up to the 10-term limit; it does not simulate a specific sender or expand macros. The headers grade covers the final HTTPS response and is not a full policy audit.
- Direct checks accept only publicly resolved hostnames. The server pins a validated IP for HTTPS/TLS, and independently validates and pins each HTTPS redirect. HTTPS and TLS checks contact the public server on port 443 only.
- On Vercel, rate limiting is best effort: 10 requests per minute per client IP **per instance**. The counter lives in memory, resets on cold start, and is not shared across instances, so a burst spread across instances can exceed 10 requests per minute. The 10-minute cache is also per instance. Local runs use a shared rate-limit bucket rather than trusting arbitrary forwarding headers. History exists only in the current browser.
- An uncached scan normally makes about 18 outbound HTTP requests (16 DNS-over-HTTPS queries, one Certificate Transparency request, and one HTTPS header check), plus one TLS handshake. SPF expansion, DMARC inheritance, redirects, and CT fallback can add requests.

See [Aprendizaje y arquitectura](APRENDIZAJE_Y_ARQUITECTURA.md) for a Spanish explanation of the modules, SSRF/DNS rebinding defenses, and maintenance.
