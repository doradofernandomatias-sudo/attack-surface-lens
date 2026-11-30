import { connect, type PeerCertificate } from "node:tls";
import { selectAddress } from "../validate/resolve";
import type { AddressRecords } from "./dns";

type CertificateFields = Pick<PeerCertificate, "issuer" | "subject" | "valid_from" | "valid_to" | "subjectaltname">;

export function parseCertificate(cert: CertificateFields, authorized: boolean, now = Date.now()) {
  const start = Date.parse(cert.valid_from);
  const end = Date.parse(cert.valid_to);
  if (!Number.isFinite(start) || !Number.isFinite(end)) throw new Error("The certificate has invalid validity dates.");
  const daysRemaining = Math.floor((end - now) / 86_400_000);
  const score = !authorized || now < start || now >= end ? 0 : daysRemaining < 7 ? 60 : daysRemaining < 30 ? 80 : 100;
  const validTo = new Date(end).toISOString();
  const issuer = cert.issuer.O ?? cert.issuer.CN;
  return {
    score,
    findings: [
      { label: "Issuer", value: Array.isArray(issuer) ? issuer.join(", ") : issuer ?? "Not provided" },
      { label: "Expires", value: validTo.slice(0, 10) },
      { label: "Days remaining", value: String(daysRemaining) },
      { label: "Trust and hostname", value: authorized ? "Verified" : "Not verified" },
    ],
    raw: { issuer: cert.issuer, subject: cert.subject, validFrom: new Date(start).toISOString(), validTo,
      daysRemaining, authorized, subjectAltName: cert.subjectaltname ?? null },
  };
}

export async function scanTls(domain: string, addresses: AddressRecords, signal: AbortSignal) {
  signal.throwIfAborted();
  return new Promise<ReturnType<typeof parseCertificate>>((resolve, reject) => {
    const socket = connect({ host: selectAddress(addresses), port: 443, servername: domain, rejectUnauthorized: false });
    const abort = () => socket.destroy(signal.reason);
    signal.addEventListener("abort", abort, { once: true });
    socket.once("error", reject);
    socket.once("close", () => {
      signal.removeEventListener("abort", abort);
      reject(new Error("The TLS connection closed before a certificate was available."));
    });
    socket.once("secureConnect", () => {
      try {
        const cert = socket.getPeerCertificate();
        if (!cert || !Object.keys(cert).length) throw new Error("The server did not provide a certificate.");
        resolve(parseCertificate(cert, socket.authorized));
      } catch (error) {
        reject(error);
      } finally {
        socket.destroy();
      }
    });
  });
}
