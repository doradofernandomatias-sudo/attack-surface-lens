import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";

const title = "Attack Surface Lens";
const description = "A passive domain security report for DNS, email, subdomains, security headers, and TLS.";

export const metadata: Metadata = { title, description, openGraph: { title, description, type: "website" } };

export default function RootLayout({ children }: { children: ReactNode }) {
  return <html lang="en"><body>{children}</body></html>;
}
