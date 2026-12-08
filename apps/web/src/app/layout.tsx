import type { Metadata, Viewport } from "next";
import { IBM_Plex_Sans, JetBrains_Mono, Sora } from "next/font/google";
import type { ReactNode } from "react";
import { Providers } from "@/components/lz/Providers";
import "./globals.css";

const display = Sora({
  subsets: ["latin"],
  weight: ["600", "700"],
  variable: "--font-display",
  display: "swap",
});

const sans = IBM_Plex_Sans({
  subsets: ["latin"],
  weight: ["400", "500", "600"],
  variable: "--font-sans",
  display: "swap",
});

const mono = JetBrains_Mono({
  subsets: ["latin"],
  weight: ["400", "500"],
  variable: "--font-mono",
  display: "swap",
});

const TAGLINE = "Post-quantum security, measured — not imagined.";

export const metadata: Metadata = {
  title: { default: "LatticeZero", template: "%s · LatticeZero" },
  description: `${TAGLINE} An open-source post-quantum cryptography lab, benchmark bench and TLS quantum-readiness assessment.`,
  applicationName: "LatticeZero",
};

export const viewport: Viewport = {
  themeColor: "#09090F",
  colorScheme: "dark light",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning className={`dark ${display.variable} ${sans.variable} ${mono.variable}`}>
      <body className="min-h-dvh">
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
