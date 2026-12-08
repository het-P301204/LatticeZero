"use client";

import { ChevronDown, Route } from "lucide-react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useState } from "react";
import { ConfidenceBadge, StatusPill, type StatusTone } from "@/components/lz/badges";
import { PageHeader } from "@/components/lz/PageHeader";
import { Inset, Panel } from "@/components/lz/Panel";
import { Reveal, Stagger, StaggerItem } from "@/components/lz/motion";
import { ScoreRing } from "@/components/lz/ScoreRing";
import { ErrorState } from "@/components/lz/states";
import { buttonVariants } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { CheckStatus, Readiness, ReadinessCategory } from "@/lib/api/types";
import { cn } from "@/lib/utils";
import { BandScale } from "./BandScale";
import { ScanPickerList, ScanSelect, useCompletedScans } from "./ScanPicker";
import { CoverageMeter } from "./ScanView";
import { SegmentedBar } from "./SegmentedBar";
import { DemoBadge } from "./shared";
import { useQuery } from "./use-api";

const PAGE_DESCRIPTION =
  "A transparent score for externally observable TLS configuration, with the evidence behind every point.";

export function ReadinessView() {
  const params = useSearchParams();
  const router = useRouter();
  const scanId = params.get("scan");
  const { scans } = useCompletedScans();
  const current = scans?.find((s) => s.id === scanId);

  return (
    <>
      <PageHeader
        title="Quantum readiness"
        description={PAGE_DESCRIPTION}
        actions={current?.is_demo ? <DemoBadge /> : undefined}
      />
      {scanId ? (
        <div className="space-y-6">
          {scans ? (
            <ScanSelect scans={scans} value={scanId} onChange={(id) => router.push(`/assess/readiness?scan=${encodeURIComponent(id)}`)} />
          ) : null}
          <ReadinessBody scanId={scanId} target={current?.target} />
        </div>
      ) : (
        <Reveal delay={0.05}>
          <ScanPickerList basePath="/assess/readiness" noun="readiness breakdown" />
        </Reveal>
      )}
    </>
  );
}

function ReadinessBody({ scanId, target }: { scanId: string; target?: string }) {
  const { data, error, loading, refetch } = useQuery<Readiness>(`/readiness/${encodeURIComponent(scanId)}`);

  if (loading) {
    return (
      <div className="space-y-4" aria-busy="true" aria-label="Loading readiness">
        <Skeleton className="h-72 rounded-[20px]" />
        <Skeleton className="h-24 rounded-[20px]" />
        <Skeleton className="h-24 rounded-[20px]" />
      </div>
    );
  }
  if (error || !data) return <ErrorState title="Could not load the readiness breakdown" error={error} onRetry={refetch} />;

  return <ReadinessContent readiness={data} scanId={scanId} target={target} />;
}

export function ReadinessContent({ readiness: r, scanId, target }: { readiness: Readiness; scanId: string; target?: string }) {
  return (
    <div className="space-y-6">
      <Reveal delay={0.05}>
        <section aria-labelledby="score-heading" className="rounded-[20px] border bg-surface p-6 sm:p-8">
          <div className="grid grid-cols-1 gap-8 lg:grid-cols-[auto_minmax(0,1fr)] lg:items-center">
            <div className="flex flex-wrap items-center gap-6 lg:flex-col">
              <ScoreRing score={r.score} max={r.max_score} band={r.band.label} size={208} />
              <CoverageMeter value={r.coverage} />
            </div>
            <div className="min-w-0 space-y-5">
              <div>
                <h2 id="score-heading" className="text-[clamp(1.4rem,1.1rem+1vw,1.9rem)]">
                  Observed readiness: {r.band.label}
                </h2>
                {target ? <p className="mt-1 font-mono text-sm break-all text-muted-foreground">{target}</p> : null}
                <p className="mt-2 max-w-[60ch] text-muted-foreground">{r.band.description}</p>
              </div>
              <BandScale score={r.score} bandId={r.band.id} />
              <p className="max-w-[70ch] text-sm text-muted-foreground">{r.disclaimer}</p>
              <p className="max-w-[70ch] text-sm text-muted-foreground">
                The score covers only what could be observed from outside. The coverage figure shows how much that was; unknown
                checks are never counted as passes.
              </p>
              <Link href={`/assess/roadmap?scan=${scanId}`} className={cn(buttonVariants({ variant: "outline" }), "min-h-11 px-4")}>
                <Route aria-hidden /> See the migration roadmap
              </Link>
            </div>
          </div>
        </section>
      </Reveal>

      <section aria-labelledby="cats-heading" className="space-y-3">
        <h2 id="cats-heading" className="text-xl">
          Six categories
        </h2>
        <Stagger stagger={0.06} className="space-y-3">
          {r.categories.map((c) => (
            <StaggerItem key={c.id}>
              <CategoryRow category={c} />
            </StaggerItem>
          ))}
        </Stagger>
      </section>

      <CalculationTable readiness={r} />
    </div>
  );
}

function CategoryRow({ category: c }: { category: ReadinessCategory }) {
  const [open, setOpen] = useState(false);
  return (
    <Collapsible open={open} onOpenChange={setOpen} className="rounded-[20px] border bg-surface">
      <CollapsibleTrigger className="grid grid-cols-1 min-h-16 w-full gap-3 rounded-[20px] p-5 text-left focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring md:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)_auto] md:items-center md:gap-6">
        <span className="min-w-0 space-y-1.5">
          <span className="block font-display text-[1.0625rem] leading-snug font-semibold">{c.name}</span>
          <ConfidenceBadge confidence={c.confidence} />
        </span>
        <span className="min-w-0">
          <SegmentedBar awarded={c.awarded} missing={c.missing} unknown={c.unknown} />
        </span>
        <span className="flex items-center justify-between gap-3 md:justify-end">
          <span className="font-display text-xl font-semibold tabular">
            {c.awarded}
            <span className="text-base font-medium text-muted-foreground"> / {c.max_points}</span>
          </span>
          <ChevronDown aria-hidden className={cn("size-5 text-muted-foreground transition-transform duration-200", open && "rotate-180")} />
          <span className="sr-only">{open ? "Hide details" : "Show details"}</span>
        </span>
      </CollapsibleTrigger>
      <CollapsibleContent className="overflow-hidden data-open:animate-collapsible-down data-closed:animate-collapsible-up">
        <div className="grid grid-cols-1 gap-4 px-5 pb-5 lg:grid-cols-2">
          <Inset className="space-y-1.5">
            <h3 className="text-sm font-medium">Methodology</h3>
            <p className="text-sm text-muted-foreground">{c.methodology}</p>
          </Inset>
          <TextList title="Evidence" items={c.evidence} empty="No evidence was recorded." />
          <TextList title="Unknowns" items={c.unknowns} empty="Nothing in this category was unknown." />
          <TextList title="Recommendations" items={c.recommendations} empty="No recommendations for this category." />
        </div>
      </CollapsibleContent>
    </Collapsible>
  );
}

function TextList({ title, items, empty }: { title: string; items: string[]; empty: string }) {
  return (
    <Inset className="space-y-1.5">
      <h3 className="text-sm font-medium">{title}</h3>
      {items.length === 0 ? (
        <p className="text-sm text-muted-foreground">{empty}</p>
      ) : (
        <ul className="space-y-1.5 text-sm text-muted-foreground">
          {items.map((i, n) => (
            <li key={n} className="flex gap-2.5">
              <span aria-hidden className="mt-2 size-1.5 shrink-0 rounded-full bg-primary-text/70" />
              <span>{i}</span>
            </li>
          ))}
        </ul>
      )}
    </Inset>
  );
}

const CHECK: Record<CheckStatus, { label: string; tone: StatusTone }> = {
  pass: { label: "Pass", tone: "success" },
  partial: { label: "Partial", tone: "warning" },
  fail: { label: "Fail", tone: "danger" },
  unknown: { label: "Unknown", tone: "neutral" },
};

function CalculationTable({ readiness }: { readiness: Readiness }) {
  const rows = readiness.categories.flatMap((c) => c.checks.map((k) => ({ category: c.name, check: k })));
  const total = rows.reduce((n, r) => n + r.check.awarded, 0);
  return (
    <Panel
      title="Exactly how this was calculated"
      description="Every check, what it is worth and what it earned. The sum of the awarded column is the score."
      padding="none"
    >
      <div className="scrollbar-thin mt-4 overflow-x-auto border-t">
        <Table>
          <caption className="sr-only">Readiness checks with status, points possible, points awarded and detail</caption>
          <TableHeader>
            <TableRow>
              <TableHead scope="col" className="pl-5">Category</TableHead>
              <TableHead scope="col">Check</TableHead>
              <TableHead scope="col">Status</TableHead>
              <TableHead scope="col" className="text-right">Points</TableHead>
              <TableHead scope="col" className="text-right">Awarded</TableHead>
              <TableHead scope="col" className="pr-5">Detail</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map(({ category, check }) => {
              const s = CHECK[check.status] ?? CHECK.unknown;
              return (
                <TableRow key={`${category}-${check.id}`}>
                  <TableCell className="max-w-[12rem] pl-5 align-top text-xs whitespace-normal text-muted-foreground">{category}</TableCell>
                  <TableHead scope="row" className="max-w-[16rem] align-top font-normal whitespace-normal text-foreground">{check.label}</TableHead>
                  <TableCell className="align-top">
                    <StatusPill tone={s.tone}>{s.label}</StatusPill>
                  </TableCell>
                  <TableCell className="text-right align-top font-mono tabular">{check.points}</TableCell>
                  <TableCell className="text-right align-top font-mono tabular">{check.awarded}</TableCell>
                  <TableCell className="max-w-[26rem] pr-5 align-top text-sm whitespace-normal text-muted-foreground">{check.detail}</TableCell>
                </TableRow>
              );
            })}
            <TableRow>
              <TableHead scope="row" colSpan={4} className="pl-5 text-right font-medium text-foreground">
                Total awarded
              </TableHead>
              <TableCell className="text-right font-mono font-medium tabular">{total}</TableCell>
              <TableCell className="pr-5 text-sm text-muted-foreground">of {readiness.max_score} possible; score {readiness.score}</TableCell>
            </TableRow>
          </TableBody>
        </Table>
      </div>
    </Panel>
  );
}
