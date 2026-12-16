"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

const LINKS = [
  { href: "/", label: "Poste de triage" },
  { href: "/file", label: "File" },
  { href: "/live", label: "Activité" },
];

export function SiteNav() {
  const pathname = usePathname();

  return (
    <nav aria-label="Sections" className="flex items-center gap-0.5">
      {LINKS.map((link) => {
        const active =
          link.href === "/file"
            ? pathname === "/file" || pathname.startsWith("/cases")
            : pathname === link.href;
        return (
          <Link
            key={link.href}
            href={link.href}
            aria-current={active ? "page" : undefined}
            className={[
              "rounded-sm px-2.5 py-1 transition-colors duration-[var(--dur-fast)]",
              active ? "bg-raised text-ink" : "text-muted hover:bg-raised hover:text-ink",
            ].join(" ")}
          >
            {link.label}
          </Link>
        );
      })}
    </nav>
  );
}
