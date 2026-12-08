"use client";

import { motion, useInView } from "motion/react";
import { ExternalLink } from "lucide-react";
import { useRouter, useSearchParams } from "next/navigation";
import { useRef, useState, type ReactNode } from "react";
import { SeverityBadge, StatusPill } from "@/components/lz/badges";
import { PageHeader } from "@/components/lz/PageHeader";
import { Panel } from "@/components/lz/Panel";
import { EASE, Reveal, useReduced } from "@/components/lz/motion";
import { ErrorState } from "@/components/lz/states";
import { Skeleton } from "@/components/ui/skeleton";
import type { MigrationPlan, MigrationStage, Priority, Recommendation } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";
import { cn } from "@/lib/utils";
import { fileSafe, PRIORITIES } from "./meta";
import { ScanPickerList, ScanSelect, useCompletedScans } from "./ScanPicker";
import { DemoBadge, DownloadActions, type DownloadItem } from "./shared";
import { useQuery } from "./use-api";

export function RoadmapView() {
  const params = useSearchParams();
  const router = useRouter();
  const scanId = params.get("scan");
  const { scans } = useCompletedScans();
  const current = scans?.find((s) => s.id === scanId);

  return (
    <>
      <PageHeader
        title="Migration roadmap"
        description="Six stages from discovery to validation, built from what this scan observed."
        actions={current?.is_demo ? <DemoBadge /> : undefined}
      />
      {scanId ? (
        <div className="space-y-6">
          {scans ? (
            <ScanSelect scans={scans} value={scanId} onChange={(id) => router.push(`/assess/roadmap?scan=${encodeURIComponent(id)}`)} />
          ) : null}
          <RoadmapBody scanId={scanId} />
        </div>
      ) : (
        <Reveal delay={0.05}>
          <ScanPickerList basePath="/assess/roadmap" noun="migration roadmap" />
        </Reveal>
      )}
    </>
  );
}

function RoadmapBody({ scanId }: { scanId: string }) {
  const { data, error, loading, refetch } = useQuery<MigrationPlan>(`/migration/${encodeURIComponent(scanId)}`);
  if (loading) {
    return (
      <div className="space-y-4" aria-busy="true" aria-label="Loading roadmap">
        <Skeleton className="h-24 rounded-[20px]" />
        <Skeleton className="h-64 rounded-[20px]" />
      </div>
    );
  }
  if (error || !data) return <ErrorState title="Could not load the roadmap" error={error} onRetry={refetch} />;
  return <Roadmap plan={data} />;
}

/** Applies the priority filter. Exported for tests. */
export function filterStages(stages: MigrationStage[], priority: Priority | "all"): MigrationStage[] {
  if (priority === "all") return stages;
  return stages.map((s) => ({ ...s, recommendations: s.recommendations.filter((r) => r.priority === priority) }));
}

export function Roadmap({ plan }: { plan: MigrationPlan }) {
  const [priority, setPriority] = useState<Priority | "all">("all");
  const stages = filterStages(plan.stages, priority);
  const all = plan.stages.flatMap((s) => s.recommendations);
  const base = fileSafe(plan.target);
  const exports: DownloadItem[] = (["json", "csv", "pdf"] as const).map((f) => ({
    key: f,
    label: f === "pdf" ? "PDF report" : f.toUpperCase(),
    path: `/reports/migration/${plan.scan_id}`,
    params: { format: f },
    filename: `latticezero-migration-${base}.${f}`,
  }));

  return (
    <div className="space-y-6">
      <Panel padding="md">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div role="group" aria-label="Filter recommendations by priority" className="flex flex-wrap items-center gap-1.5">
            <Chip active={priority === "all"} onClick={() => setPriority("all")}>
              All ({all.length})
            </Chip>
            {PRIORITIES.map((p) => {
              const n = all.filter((r) => r.priority === p).length;
              return n > 0 ? (
                <Chip key={p} active={priority === p} onClick={() => setPriority(p)}>
                  {p[0].toUpperCase() + p.slice(1)} ({n})
                </Chip>
              ) : null;
            })}
          </div>
          <DownloadActions items={exports} />
        </div>
        <p className="mt-3 text-sm text-muted-foreground">
          Generated {formatDateTime(plan.generated_at)} for <span className="font-mono">{plan.target}</span>. These are engineering
          recommendations from external observation, not a compliance plan.
        </p>
      </Panel>

      <Timeline stages={stages} filtered={priority !== "all"} />
    </div>
  );
}

function Chip({ active, onClick, children }: { active: boolean; onClick: () => void; children: ReactNode }) {
  return (
    <button
      type="button"
      aria-pressed={active}
      onClick={onClick}
      className={cn(
        "min-h-11 rounded-full border px-3.5 text-sm transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring sm:min-h-9",
        active ? "border-primary/50 bg-primary/15 font-medium text-primary-text" : "border-border bg-surface-2 text-muted-foreground hover:text-foreground",
      )}
    >
      {children}
    </button>
  );
}

function Timeline({ stages, filtered }: { stages: MigrationStage[]; filtered: boolean }) {
  const reduce = useReduced();
  const ref = useRef<HTMLOListElement>(null);
  const inView = useInView(ref, { once: true, amount: 0.05 });
  const show = reduce || inView;

  return (
    <ol ref={ref} aria-label="Migration stages" className="relative space-y-8 pl-0">
      {/* The line draws once, top to bottom. */}
      <motion.span
        aria-hidden
        className="absolute top-5 bottom-5 left-[19px] w-0.5 origin-top rounded-full bg-gradient-to-b from-primary via-accent to-border"
        initial={reduce ? false : { scaleY: 0 }}
        animate={{ scaleY: show ? 1 : 0 }}
        transition={{ duration: 1.1, ease: EASE }}
      />
      {stages.map((s, i) => (
        <motion.li
          key={s.id}
          className="relative grid grid-cols-[40px_minmax(0,1fr)] gap-x-4 sm:gap-x-6"
          initial={reduce ? false : { opacity: 0, y: 12 }}
          animate={show ? { opacity: 1, y: 0 } : undefined}
          transition={{ duration: 0.4, ease: EASE, delay: reduce ? 0 : 0.15 + i * 0.12 }}
        >
          <span className="z-10 grid size-10 place-items-center rounded-full border border-primary/50 bg-surface font-display text-sm font-semibold text-primary-text tabular">
            {s.id}
          </span>
          <div className="min-w-0 space-y-4">
            <div>
              <h2 className="text-xl">{s.name}</h2>
              <p className="mt-1 max-w-[65ch] text-sm text-muted-foreground">{s.summary}</p>
            </div>
            {s.recommendations.length === 0 ? (
              <p className="rounded-2xl border border-dashed px-4 py-3 text-sm text-muted-foreground">
                {filtered ? "No recommendations at this stage match the filter." : "No recommendations at this stage for this scan."}
              </p>
            ) : (
              <ul className="space-y-3">
                {s.recommendations.map((r) => (
                  <li key={r.id}>
                    <RecommendationCard rec={r} />
                  </li>
                ))}
              </ul>
            )}
          </div>
        </motion.li>
      ))}
    </ol>
  );
}

function RecommendationCard({ rec: r }: { rec: Recommendation }) {
  return (
    <article className="rounded-[20px] border bg-surface p-5">
      <header className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={r.priority} />
        <StatusPill tone="neutral" icon={undefined}>
          {r.complexity[0].toUpperCase() + r.complexity.slice(1)} complexity
        </StatusPill>
        <span className="font-mono text-xs text-muted-foreground">{r.id}</span>
        {r.finding_id ? <span className="font-mono text-xs text-muted-foreground">from {r.finding_id}</span> : null}
      </header>
      <h3 className="mt-3 text-[1.0625rem] leading-snug">{r.title}</h3>
      <p className="mt-1.5 max-w-[75ch] text-sm text-muted-foreground">{r.description}</p>

      <dl className="mt-4 grid gap-x-6 gap-y-4 text-sm md:grid-cols-2">
        <Field label="Action">{r.action}</Field>
        <Field label="Technical impact">{r.technical_impact}</Field>
        <Field label="Compatibility">{r.compatibility}</Field>
        <Field label="How to verify">{r.verification}</Field>
        <Field label="Dependencies">
          {r.dependencies.length === 0 ? (
            "None"
          ) : (
            <ul className="list-disc space-y-0.5 pl-4">
              {r.dependencies.map((d) => (
                <li key={d}>{d}</li>
              ))}
            </ul>
          )}
        </Field>
        <Field label="References">
          {r.references.length === 0 ? (
            "None"
          ) : (
            <ul className="space-y-0.5">
              {r.references.map((ref) => (
                <li key={ref.url}>
                  <a
                    href={ref.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex min-h-8 items-center gap-1.5 text-accent underline-offset-4 hover:underline"
                  >
                    {ref.label}
                    <ExternalLink className="size-3.5" aria-hidden />
                    <span className="sr-only">(opens in a new tab)</span>
                  </a>
                </li>
              ))}
            </ul>
          )}
        </Field>
      </dl>
    </article>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="font-medium">{label}</dt>
      <dd className="mt-0.5 text-muted-foreground">{children}</dd>
    </div>
  );
}
