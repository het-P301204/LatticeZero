"use client";

import { ArrowLeft, ExternalLink } from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { EmptyState, ErrorState, PageHeader, Panel, Reveal, StatusPill } from "@/components/lz";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, isApiError } from "@/lib/api/client";
import type { AlgorithmRef } from "@/lib/api/types";
import { formatBytes } from "@/lib/format";
import { BookOpenText } from "lucide-react";
import { QuantumStatusPill, STATUS_META, categoryLabel, findAlgorithm } from "./algo-meta";
import { SizeChart } from "./SizeChart";

function BackLink() {
  return (
    <Button asChild variant="ghost" size="sm" className="-ml-2 mb-4 min-h-11 sm:min-h-9">
      <Link href="/research/algorithms">
        <ArrowLeft className="size-4" aria-hidden />
        All algorithms
      </Link>
    </Button>
  );
}

function BulletList({ items }: { items: string[] }) {
  if (!items?.length) return <p className="text-sm text-muted-foreground">None listed.</p>;
  return (
    <ul className="list-disc space-y-1.5 pl-5 text-sm marker:text-muted-foreground">
      {items.map((t) => (
        <li key={t}>{t}</li>
      ))}
    </ul>
  );
}

export function AlgorithmDetail({ id }: { id: string }) {
  // Results are tagged with the id they belong to, so a previous id's algorithm or 404 never shows for a new id.
  const [loaded, setLoaded] = useState<{ id: string; algo: AlgorithmRef | null; error: unknown }>({ id, algo: null, error: null });
  const [all, setAll] = useState<AlgorithmRef[]>([]);
  const algo = loaded.id === id ? loaded.algo : null;
  const error = loaded.id === id ? loaded.error : null;
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let live = true;
    api
      .get<AlgorithmRef>(`/algorithms/${encodeURIComponent(id)}`)
      .then((d) => live && setLoaded({ id, algo: d, error: null }))
      .catch((e) => live && setLoaded({ id, algo: null, error: e }));
    // The list only adds links for migration alternatives; failure is not fatal.
    api
      .get<AlgorithmRef[]>("/algorithms")
      .then((d) => live && setAll(d))
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, [id, attempt]);

  const retry = useCallback(() => {
    setLoaded({ id, algo: null, error: null });
    setAttempt((n) => n + 1);
  }, [id]);

  if (error) {
    if (isApiError(error) && error.status === 404) {
      return (
        <>
          <BackLink />
          <EmptyState
            icon={BookOpenText}
            title="Algorithm not found"
            action={
              <Button asChild variant="outline">
                <Link href="/research/algorithms">Browse all algorithms</Link>
              </Button>
            }
          >
            There is no reference entry called <span className="font-mono">{id}</span>.
          </EmptyState>
        </>
      );
    }
    return (
      <>
        <BackLink />
        <ErrorState title="Could not load this algorithm" error={error} onRetry={retry} />
      </>
    );
  }

  if (!algo) {
    return (
      <div aria-busy="true" aria-label="Loading algorithm" className="space-y-4">
        <Skeleton className="h-10 w-2/3 rounded-xl" />
        <Skeleton className="h-24 rounded-2xl" />
        <Skeleton className="h-64 rounded-[20px]" />
      </div>
    );
  }

  const sizeColumns = [
    { key: "public_key", label: "Public key" },
    { key: "private_key", label: "Private key" },
    { key: "ciphertext", label: "Ciphertext" },
    { key: "signature", label: "Signature" },
    { key: "shared_secret", label: "Shared secret" },
  ] as const;
  const shownCols = sizeColumns.filter((c) => algo.parameter_sets.some((p) => typeof p[c.key] === "number"));
  const hasCategory = algo.parameter_sets.some((p) => p.security_category !== undefined && p.security_category !== null);
  const hasNotes = algo.parameter_sets.some((p) => p.notes);

  return (
    <>
      <BackLink />
      <PageHeader
        title={<span className="font-mono text-[0.9em]">{algo.name}</span>}
        description={algo.summary}
        actions={
          <>
            <StatusPill tone="neutral" icon={BookOpenText}>
              {categoryLabel(algo.category)}
            </StatusPill>
            <QuantumStatusPill status={algo.quantum_status} />
          </>
        }
      />
      <Reveal delay={0.05} className="space-y-6">
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <Panel title="Purpose" className="lg:col-span-2">
            <p className="max-w-[70ch] text-sm leading-relaxed">{algo.purpose}</p>
            <p className="mt-3 text-sm text-muted-foreground">Family: {algo.family}</p>
          </Panel>
          <Panel title="Standards">
            {algo.standard?.length ? (
              <ul className="space-y-2 text-sm">
                {algo.standard.map((s) => (
                  <li key={s.url}>
                    <a
                      href={s.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex min-h-11 items-center gap-1.5 text-accent underline-offset-4 hover:underline sm:min-h-0"
                    >
                      {s.label}
                      <ExternalLink className="size-3.5" aria-hidden />
                      <span className="sr-only">(opens in a new tab)</span>
                    </a>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-muted-foreground">No standard listed.</p>
            )}
          </Panel>
        </div>

        {algo.parameter_sets.length > 0 ? (
          <Panel title="Parameter sets" description="Sizes in bytes, from the standard. They are reference values, not measurements.">
            <div className="scrollbar-thin overflow-x-auto rounded-2xl border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead scope="col">Parameter set</TableHead>
                    {hasCategory ? <TableHead scope="col">Security category</TableHead> : null}
                    {shownCols.map((c) => (
                      <TableHead key={c.key} scope="col" className="text-right whitespace-nowrap">
                        {c.label}
                      </TableHead>
                    ))}
                    {hasNotes ? <TableHead scope="col">Notes</TableHead> : null}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {algo.parameter_sets.map((p) => (
                    <TableRow key={p.name}>
                      <TableHead scope="row" className="font-mono font-medium whitespace-nowrap text-foreground">
                        {p.name}
                      </TableHead>
                      {hasCategory ? <TableCell className="font-mono tabular">{p.security_category ?? "—"}</TableCell> : null}
                      {shownCols.map((c) => (
                        <TableCell key={c.key} className="text-right font-mono tabular whitespace-nowrap">
                          {typeof p[c.key] === "number" ? formatBytes(p[c.key] as number) : "—"}
                        </TableCell>
                      ))}
                      {hasNotes ? <TableCell className="min-w-48 text-sm whitespace-normal text-muted-foreground">{p.notes ?? ""}</TableCell> : null}
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </Panel>
        ) : null}

        <SizeChart sets={algo.parameter_sets} algorithmName={algo.name} />

        <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
          <Panel title="Security assumptions">
            <p className="max-w-[70ch] text-sm leading-relaxed">{algo.security_assumptions}</p>
          </Panel>
          <Panel title="Quantum considerations" description={STATUS_META[algo.quantum_status]?.hint}>
            <p className="max-w-[70ch] text-sm leading-relaxed">{algo.quantum_considerations}</p>
          </Panel>
          <Panel title="Use cases">
            <BulletList items={algo.use_cases} />
          </Panel>
          <Panel title="Implementation notes">
            <BulletList items={algo.implementation_notes} />
          </Panel>
        </div>

        <Panel title="Migration alternatives" description="Where to look when moving away from, or alongside, this algorithm.">
          {algo.migration_alternatives?.length ? (
            <ul className="flex flex-wrap gap-2">
              {algo.migration_alternatives.map((alt) => {
                const target = findAlgorithm(all, alt);
                return (
                  <li key={alt}>
                    {target ? (
                      <Link
                        href={`/research/algorithms/${encodeURIComponent(target.id)}`}
                        className="inline-flex min-h-11 items-center rounded-full border bg-surface-2 px-4 font-mono text-sm transition-colors hover:border-primary/50 hover:text-primary-text sm:min-h-9"
                      >
                        {alt}
                      </Link>
                    ) : (
                      <span className="inline-flex min-h-9 items-center rounded-full border border-dashed px-4 text-sm text-muted-foreground">
                        {alt}
                      </span>
                    )}
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="text-sm text-muted-foreground">No alternatives listed.</p>
          )}
        </Panel>
      </Reveal>
    </>
  );
}
