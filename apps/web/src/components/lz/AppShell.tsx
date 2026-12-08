"use client";

import { ChevronRight } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import type { CSSProperties, ReactNode } from "react";
import { useMounted } from "@/lib/hooks";
import { breadcrumbFor } from "@/lib/nav";
import { cn } from "@/lib/utils";
import { BrandMark } from "./brand";
import { CommandMenu } from "./CommandMenu";
import { MobileNav } from "./MobileNav";
import { SidebarNav, useSidebarCollapsed } from "./SidebarNav";
import { ThemeToggle } from "./ThemeToggle";

function Breadcrumb() {
  const pathname = usePathname();
  const crumbs = breadcrumbFor(pathname);
  return (
    <nav aria-label="Breadcrumb" className="min-w-0">
      <ol className="flex min-w-0 items-center gap-1.5 text-sm text-muted-foreground">
        {crumbs.map((crumb, i) => {
          const last = i === crumbs.length - 1;
          return (
            <li
              key={`${crumb.label}-${i}`}
              className={cn("flex min-w-0 items-center gap-1.5", !last && "hidden sm:flex")}
            >
              {i > 0 ? <ChevronRight className="hidden size-3.5 shrink-0 sm:block" aria-hidden /> : null}
              {crumb.href && !last ? (
                <Link href={crumb.href} className="truncate rounded-md hover:text-foreground">
                  {crumb.label}
                </Link>
              ) : (
                <span className={cn("truncate", last && "font-medium text-foreground")} aria-current={last ? "page" : undefined}>
                  {crumb.label}
                </span>
              )}
            </li>
          );
        })}
      </ol>
    </nav>
  );
}

/**
 * Application frame: skip link, fixed sidebar (>= 1024px, collapsible to an icon
 * rail), top bar with breadcrumb and command search, and `<main id="main">`.
 */
export function AppShell({ children }: { children: ReactNode }) {
  const [collapsed, setCollapsed] = useSidebarCollapsed();
  const mounted = useMounted();
  const style = { "--sidebar-w": collapsed ? "76px" : "272px" } as CSSProperties;

  return (
    <div style={style} className="min-h-dvh">
      <a
        href="#main"
        className="sr-only z-[100] rounded-xl bg-primary px-4 py-2.5 text-sm font-medium text-primary-foreground focus:not-sr-only focus:fixed focus:top-4 focus:left-4"
      >
        Skip to content
      </a>

      <aside
        aria-label="Sidebar"
        className={cn(
          "fixed inset-y-0 left-0 z-40 hidden w-(--sidebar-w) border-r bg-surface lg:block",
          mounted && "transition-[width] duration-300 ease-out-quint",
        )}
      >
        <SidebarNav collapsed={collapsed} onToggleCollapsed={() => setCollapsed(!collapsed)} />
      </aside>

      <div className={cn("flex min-h-dvh flex-col lg:pl-(--sidebar-w)", mounted && "transition-[padding] duration-300 ease-out-quint")}>
        <header className="sticky top-0 z-30 flex h-16 items-center gap-2 border-b bg-background/85 px-3 backdrop-blur-md sm:gap-3 sm:px-6 lg:px-10">
          <MobileNav />
          <Link href="/" aria-label="LatticeZero dashboard" className="rounded-xl lg:hidden">
            <BrandMark size={28} />
          </Link>
          <div className="min-w-0 flex-1 pl-1 lg:pl-0">
            <Breadcrumb />
          </div>
          <CommandMenu />
          <ThemeToggle className="size-11 lg:hidden" />
        </header>

        <main id="main" tabIndex={-1} className="w-full max-w-[1280px] flex-1 px-4 py-8 outline-none sm:px-6 lg:px-10 lg:py-10">
          {children}
        </main>
      </div>
    </div>
  );
}
