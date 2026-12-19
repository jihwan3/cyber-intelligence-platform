import type { Metadata, Viewport } from "next";
import Shell from "@/components/Shell";
import "./globals.css";

// Pages serves the site under /<repo>/, so icon URLs need the base path; browsers' default /favicon.ico lookup misses it.
const base = process.env.NEXT_PUBLIC_BASE_PATH || "";

export const metadata: Metadata = {
  title: "Cyber Intelligence Platform by BAE JIHWAN",
  description: "Data-driven Cyber Threat Intelligence & Executive Decision Support",
  robots: { index: false, follow: false },
  icons: {
    icon: [
      { url: `${base}/favicon.ico`, sizes: "48x48" },
      { url: `${base}/icon-32.png`, sizes: "32x32", type: "image/png" },
      { url: `${base}/icon.svg`, type: "image/svg+xml" },
    ],
    apple: { url: `${base}/apple-icon.png`, sizes: "180x180" },
  },
};
export const viewport: Viewport = { width: "device-width", initialScale: 1 };

// Static hosting cannot set response headers, so a CSP meta tag restricts loads to this origin.
// 'unsafe-inline' for scripts is required by Next.js static export's inline bootstrap.
const CSP = [
  "default-src 'self'", "script-src 'self' 'unsafe-inline'", "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:", "connect-src 'self'", "font-src 'self'", "object-src 'none'",
  "base-uri 'self'", "form-action 'none'",
].join("; ");

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="ko" suppressHydrationWarning>
      <head>
        {/* dev server needs eval for hot reload; the policy applies to the built site */}
        {process.env.NODE_ENV === "production" && <meta httpEquiv="Content-Security-Policy" content={CSP} />}
        <meta name="referrer" content="no-referrer" />
      </head>
      <body><Shell>{children}</Shell></body>
    </html>
  );
}
