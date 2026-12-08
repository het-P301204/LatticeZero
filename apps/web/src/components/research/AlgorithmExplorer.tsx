"use client";

import { AnimatePresence, motion } from "motion/react";
import { ArrowUpRight, BookOpenText, Search, X } from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { EASE, EmptyState, ErrorState, StatusPill, useReduced } from "@/components/lz";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api/client";
import type { AlgorithmRef, QuantumStatus } from "@/lib/api/types";
import { cn } from "@/lib/utils";
import { CATEGORY_FILTERS, QuantumStatusPill, STATUS_META, STATUS_ORDER, categoryLabel } from "./algo-meta";

/** Pure filter used by the list and by tests. */
export function filterAlgorithms(
  list: AlgorithmRef[],
  query: string,
  categories: ReadonlySet<string>,
  statuses: ReadonlySet<QuantumStatus>,
): AlgorithmRef[] {
  const q = query.trim().toLowerCase();
  return list.filter((a) => {
    if (categories.size && !categories.has(a.category)) return false;
    if (statuses.size && !statuses.has(a.quantum_status)) return false;
    if (!q) return true;
    const hay = [
      a.id,
      a.name,
      a.family,
      categoryLabel(a.category),
      a.summary,
      a.purpose,
      ...(a.use_cases ?? []),
      // Let "ML-KEM-768" or "P-256" find the family that defines that parameter set.
      ...(a.parameter_sets ?? []).map((p) => p.name),
    ]
      .join(" ")
      .toLowerCase();
    return q.split(/\s+/).every((word) => hay.includes(word));
  });
}

function Chip({ pressed, onClick, children }: { pressed: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      aria-pressed={pressed}
      onClick={onClick}
      className={cn(
        "inline-flex min-h-11 items-center gap-1.5 rounded-full border px-4 text-sm font-medium transition-colors outline-none focus-visible:ring-3 focus-visible:ring-ring/50 sm:min-h-9 sm:px-3.5",
        pressed
          ? "border-primary/60 bg-primary/15 text-primary-text"
          : "border-border bg-surface text-muted-foreground hover:bg-muted hover:text-foreground",
      )}
    >
      {children}
    </button>
  );
}

function toggle<T>(set: ReadonlySet<T>, value: T): Set<T> {
  const next = new Set(set);
  if (next.has(value)) next.delete(value);
  else next.add(value);
  return next;
}

export function AlgorithmExplorer() {
  const reduce = useReduced();
  const [items, setItems] = useState<AlgorithmRef[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [attempt, setAttempt] = useState(0);
  const [query, setQuery] = useState("");
  const [cats, setCats] = useState<ReadonlySet<string>>(new Set());
  const [statuses, setStatuses] = useState<ReadonlySet<QuantumStatus>>(new Set());

  useEffect(() => {
    let live = true;
    api
      .get<AlgorithmRef[]>("/algorithms")
      .then((d) => live && setItems(d))
      .catch((e) => live && setError(e));
    return () => {
      live = false;
    };
  }, [attempt]);

  const retry = useCallback(() => {
    setError(null);
    setItems(null);
    setAttempt((n) => n + 1);
  }, []);

  const shown = useMemo(() => (items ? filterAlgorithms(items, query, cats, statuses) : []), [items, query, cats, statuses]);
  const filtering = query.trim() !== "" || cats.size > 0 || statuses.size > 0;
  const clear = () => {
    setQuery("");
    setCats(new Set());
    setStatuses(new Set());
  };

  return (
    <div className="space-y-6">
      <div className="space-y-4 rounded-[20px] border bg-surface p-5">
        <div className="space-y-1.5">
          <Label htmlFor="algo-search">Search algorithms</Label>
          <div className="relative">
            <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden />
            <Input
              id="algo-search"
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Name, family or use case, for example lattice or signing"
              className="h-11 pl-9 sm:h-10"
              autoComplete="off"
            />
          </div>
        </div>
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <fieldset className="space-y-2">
            <legend className="mb-2 text-sm font-medium">Category</legend>
            <div className="flex flex-wrap gap-2">
              {CATEGORY_FILTERS.map((c) => (
                <Chip key={c.id} pressed={cats.has(c.id)} onClick={() => setCats((s) => toggle(s, c.id))}>
                  {c.label}
                </Chip>
              ))}
            </div>
          </fieldset>
          <fieldset className="space-y-2">
            <legend className="mb-2 text-sm font-medium">Quantum status</legend>
            <div className="flex flex-wrap gap-2">
              {STATUS_ORDER.map((s) => {
                const m = STATUS_META[s];
                const Icon = m.icon;
                return (
                  <Chip key={s} pressed={statuses.has(s)} onClick={() => setStatuses((cur) => toggle(cur, s))}>
                    <Icon className="size-3.5" aria-hidden />
                    {m.label}
                  </Chip>
                );
              })}
            </div>
          </fieldset>
        </div>
        <div className="flex min-h-9 flex-wrap items-center justify-between gap-2 text-sm text-muted-foreground">
          <p role="status" aria-live="polite">
            {items ? `${shown.length} of ${items.length} algorithms` : "Loading algorithms"}
          </p>
          {filtering ? (
            <button
              type="button"
              onClick={clear}
              className="inline-flex min-h-11 items-center gap-1.5 rounded-full px-3 text-foreground underline-offset-4 hover:underline sm:min-h-9"
            >
              <X className="size-3.5" aria-hidden />
              Clear filters
            </button>
          ) : null}
        </div>
      </div>

      {error ? (
        <ErrorState title="Could not load the algorithm reference" error={error} onRetry={retry} />
      ) : !items ? (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3" aria-hidden>
          {Array.from({ length: 6 }, (_, i) => (
            <Skeleton key={i} className="h-44 rounded-2xl" />
          ))}
        </div>
      ) : shown.length === 0 ? (
        <EmptyState
          icon={BookOpenText}
          title="No algorithms match"
          action={
            <button type="button" onClick={clear} className="min-h-11 rounded-xl border px-4 text-sm font-medium hover:bg-muted">
              Clear filters
            </button>
          }
        >
          Try a shorter search or remove a filter.
        </EmptyState>
      ) : (
        <ul className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          <AnimatePresence initial={false} mode="popLayout">
            {shown.map((a) => (
              <motion.li
                key={a.id}
                layout={!reduce}
                initial={reduce ? false : { opacity: 0, scale: 0.97 }}
                animate={{ opacity: 1, scale: 1 }}
                exit={reduce ? { opacity: 0 } : { opacity: 0, scale: 0.97 }}
                transition={{ duration: 0.22, ease: EASE }}
              >
                <Link
                  href={`/research/algorithms/${encodeURIComponent(a.id)}`}
                  className="group flex h-full flex-col gap-3 rounded-2xl border bg-surface p-5 transition-colors outline-none hover:border-primary/50 hover:bg-surface-2 focus-visible:ring-3 focus-visible:ring-ring/50"
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <h2 className="font-mono text-base font-medium break-words">{a.name}</h2>
                      <p className="mt-0.5 text-sm text-muted-foreground">{a.family}</p>
                    </div>
                    <ArrowUpRight
                      className="size-4 shrink-0 text-muted-foreground transition-transform duration-200 group-hover:translate-x-0.5 group-hover:-translate-y-0.5"
                      aria-hidden
                    />
                  </div>
                  <p className="line-clamp-3 text-sm text-muted-foreground">{a.summary}</p>
                  <div className="mt-auto flex flex-wrap items-center gap-2 pt-1">
                    <StatusPill tone="neutral" icon={BookOpenText}>
                      {categoryLabel(a.category)}
                    </StatusPill>
                    <QuantumStatusPill status={a.quantum_status} />
                  </div>
                  {a.standard?.length ? (
                    <p className="text-xs text-muted-foreground">{a.standard.map((s) => s.label).join(", ")}</p>
                  ) : null}
                </Link>
              </motion.li>
            ))}
          </AnimatePresence>
        </ul>
      )}
    </div>
  );
}
