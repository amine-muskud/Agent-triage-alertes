import type { Metadata } from "next";
import Link from "next/link";

import { SiteNav } from "@/components/site-nav";
import { CLIENT_ID } from "@/lib/api";

import "./globals.css";

export const metadata: Metadata = {
  title: {
    default: "AI Alert Triage",
    template: "%s — AI Alert Triage",
  },
  description: "Triage d'alertes de sécurité assisté par agent IA, décision humaine.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="fr">
      <body className="min-h-dvh bg-canvas text-ink">
        <a
          href="#contenu"
          className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-[var(--z-toast)] focus:rounded-sm focus:bg-accent focus:px-3 focus:py-2 focus:text-accent-ink"
        >
          Aller au contenu
        </a>

        <div className="flex min-h-dvh flex-col">
          <header
            className="sticky top-0 border-b border-line bg-surface/95 backdrop-blur-sm print-hidden"
            style={{ zIndex: "var(--z-sticky)" }}
          >
            <div className="mx-auto flex h-12 max-w-[1180px] items-center gap-5 px-5">
              <Link
                href="/"
                className="flex items-baseline gap-2.5 no-underline"
                aria-label="AI Alert Triage, accueil"
              >
                <span className="font-semibold tracking-tight">AI Alert Triage</span>
                <span className="cote hidden sm:inline">{CLIENT_ID}</span>
              </Link>

              <span className="h-4 w-px bg-line" aria-hidden="true" />

              <SiteNav />

              <p className="ml-auto hidden text-xs text-faint lg:block">
                Instruit par l&apos;agent · tranché par l&apos;analyste
              </p>
            </div>
          </header>

          <main id="contenu" className="flex-1">
            {children}
          </main>
        </div>
      </body>
    </html>
  );
}
