import type { Metadata, Viewport } from "next";
import Shell from "@/components/Shell";
import "./globals.css";

export const metadata: Metadata = {
  title: "Cyber Intelligence Platform with Claude",
  description: "Data-driven Cyber Threat Intelligence & Executive Decision Support",
  robots: { index: false, follow: false },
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
