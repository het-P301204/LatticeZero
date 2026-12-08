"use client";

import { Moon, Search, Sun } from "lucide-react";
import { useRouter } from "next/navigation";
import { useTheme } from "next-themes";
import { useCallback, useEffect, useState } from "react";
import {
  Command,
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from "@/components/ui/command";
import { useIsMac } from "@/lib/hooks";
import { NAV_GROUPS } from "@/lib/nav";
import { cn } from "@/lib/utils";

/**
 * Word-based scoring instead of cmdk's default fuzzy match, so a word such as "theme"
 * cannot match unrelated pages through scattered letters. Exported for tests.
 */
export function commandFilter(value: string, search: string, keywords?: string[]): number {
  const q = search.trim().toLowerCase();
  if (!q) return 1;
  const hay = [value, ...(keywords ?? [])].join(" ").toLowerCase();
  if (value.toLowerCase().startsWith(q)) return 1;
  const words = hay.split(/\s+/);
  if (q.split(/\s+/).every((t) => words.some((w) => w.startsWith(t)))) return 0.9;
  return hay.includes(q) ? 0.5 : 0;
}

/**
 * Search trigger plus a command palette (Cmd+K / Ctrl+K) that jumps to every
 * page and can switch the theme.
 */
export function CommandMenu({ className }: { className?: string }) {
  const [open, setOpen] = useState(false);
  const router = useRouter();
  const { resolvedTheme, setTheme } = useTheme();
  const isMac = useIsMac();

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() === "k" && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        setOpen((o) => !o);
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  const go = useCallback(
    (href: string) => {
      setOpen(false);
      router.push(href);
    },
    [router],
  );

  const nextTheme = resolvedTheme === "light" ? "dark" : "light";

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        aria-label="Search pages"
        aria-keyshortcuts="Control+K Meta+K"
        className={cn(
          "inline-flex h-11 items-center gap-2 rounded-xl border border-input bg-surface-2 px-3 text-sm text-muted-foreground transition-colors hover:text-foreground sm:h-10 sm:min-w-56 sm:justify-between",
          className,
        )}
      >
        <span className="inline-flex items-center gap-2">
          <Search className="size-4" aria-hidden />
          <span className="hidden sm:inline">Search pages</span>
        </span>
        <kbd className="hidden rounded-md border bg-background px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground sm:inline">
          {isMac ? "⌘ K" : "Ctrl K"}
        </kbd>
      </button>

      <CommandDialog
        open={open}
        onOpenChange={setOpen}
        title="Search pages"
        description="Jump to any page in LatticeZero"
      >
        {/* This shadcn CommandDialog no longer adds the cmdk root itself. */}
        <Command filter={commandFilter}>
          <CommandInput placeholder="Search pages and actions" />
          <CommandList>
            <CommandEmpty>No page matches that search.</CommandEmpty>
            {NAV_GROUPS.map((group) => (
              <CommandGroup key={group.label} heading={group.label}>
                {group.items.map((item) => (
                  <CommandItem
                    key={item.href}
                    value={item.label}
                    keywords={[group.label, ...(item.keywords ?? [])]}
                    onSelect={() => go(item.href)}
                  >
                    <item.icon className="text-muted-foreground" aria-hidden />
                    {item.label}
                  </CommandItem>
                ))}
              </CommandGroup>
            ))}
            <CommandSeparator />
            <CommandGroup heading="Actions">
              <CommandItem
                value={`Switch to ${nextTheme} theme`}
                keywords={["theme", "appearance", "dark", "light", "mode"]}
                onSelect={() => {
                  setTheme(nextTheme);
                  setOpen(false);
                }}
              >
                {nextTheme === "light" ? (
                  <Sun aria-hidden />
                ) : (
                  <Moon aria-hidden />
                )}
                Switch to {nextTheme} theme
              </CommandItem>
            </CommandGroup>
          </CommandList>
        </Command>
      </CommandDialog>
    </>
  );
}
