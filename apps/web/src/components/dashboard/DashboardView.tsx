"use client";

import { Activity, FlaskConical, Gauge, LoaderCircle, Radar, ShieldCheck, Timer, Trash2, Layers } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { toast } from "sonner";
import { CoverageMeter } from "@/components/assess/ScanView";
import { ConfirmDialog, DemoBadge, PqcStatusPill } from "@/components/assess/shared";
import { errorMessage, useQuery } from "@/components/assess/use-api";
import { SeverityBadge, StatusPill } from "@/components/lz/badges";
import { Reveal, Stagger, StaggerItem } from "@/components/lz/motion";
import { Panel } from "@/components/lz/Panel";
import { ScoreRing } from "@/components/lz/ScoreRing";
import { EmptyState, ErrorState } from "@/components/lz/states";
import { StatTile } from "@/components/lz/StatTile";
import { Button, buttonVariants } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api/client";
import { useCapabilities } from "@/lib/api/hooks";
import type { Capabilities, Dashboard } from "@/lib/api/types";
import { formatRelative } from "@/lib/format";
import { cn } from "@/lib/utils";
import { BarList } from "./BarList";
import { DistributionChart } from "./DistributionChart";
import { Hero } from "./Hero";

export function DashboardPage() {
  return (
    <div className="space-y-6">
      <Hero />
      <DashboardData />
    </div>
  );
}

function DashboardData() {
  const { data, error, loading, refetch } = useQuery<Dashboard>("/dashboard");
  const caps = useCapabilities();
  const demoAllowed = caps.data?.features.demo_data !== false;
  const [seeding, setSeeding] = useState(false);
  const [confirmRemove, setConfirmRemove] = useState(false);
  const [removing, setRemoving] = useState(false);

  async function seed() {
    setSeeding(true);
    try {
      await api.post("/demo/seed");
      toast.success("Demo data loaded");
      refetch();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setSeeding(false);
    }
  }

  async function removeDemo() {
    setRemoving(true);
    try {
      await api.del("/demo");
      toast.success("Demo data removed");
      setConfirmRemove(false);
      refetch();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setRemoving(false);
    }
  }

  if (loading) return <DashboardSkeleton />;
  if (error || !data) return <ErrorState title="Could not load the dashboard" error={error} onRetry={refetch} />;

  const d = data;
  const empty = d.totals.scans === 0 && d.totals.benchmark_runs === 0;
  const demo = d.has_demo_data ? <DemoBadge /> : undefined;

  return (
    <>
      {d.has_demo_data ? (
        <Reveal>
          <div
            role="status"
            className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-accent/40 bg-accent/8 px-5 py-3"
          >
            <p className="flex items-center gap-2.5 text-sm">
              <FlaskConical className="size-4 shrink-0 text-accent" aria-hidden />
              Demo data is included in these figures. It is sample data, not measurements of real sites.
            </p>
            <Button type="button" variant="outline" className="min-h-11 px-4" onClick={() => setConfirmRemove(true)}>
              <Trash2 aria-hidden /> Remove demo data
            </Button>
          </div>
        </Reveal>
      ) : null}

      {empty ? (
        <EmptyState
          icon={Radar}
          title="Welcome to LatticeZero"
          className="py-14"
          action={
            <div className="flex flex-wrap justify-center gap-3">
              <Link href="/assess/scanner" className={cn(buttonVariants(), "min-h-11 px-5")}>
                <Radar aria-hidden /> Scan a website
              </Link>
              {demoAllowed ? (
                <Button type="button" variant="outline" className="min-h-11 px-5" onClick={seed} disabled={seeding}>
                  {seeding ? <LoaderCircle className="animate-spin" aria-hidden /> : <FlaskConical aria-hidden />}
                  Load demo data
                </Button>
              ) : null}
            </div>
          }
        >
          Nothing has been measured yet. Scan a website to see real results here
          {demoAllowed ? ", or load labelled demo data to explore the dashboard" : ""}.
        </EmptyState>
      ) : (
        <Populated d={d} demo={demo} />
      )}

      <EnginePanel caps={caps.data} loading={caps.loading} offline={caps.offline} />

      <ConfirmDialog
        open={confirmRemove}
        onOpenChange={setConfirmRemove}
        title="Remove demo data?"
        description="Only the seeded demo scans and benchmarks are deleted. Your own scans and results are not touched."
        confirmLabel="Remove demo data"
        busy={removing}
        onConfirm={removeDemo}
      />
    </>
  );
}

function Populated({ d, demo }: { d: Dashboard; demo: React.ReactNode }) {
  const t = d.totals;
  return (
    <>
      <section aria-label="Totals">
        <Stagger delay={0.05} className="grid grid-cols-2 gap-px overflow-hidden rounded-[20px] border bg-border lg:grid-cols-5">
          {[
            <StatTile key="a" label="Completed assessments" value={t.completed_scans} icon={Radar} />,
            <StatTile key="b" label="Confirmed hybrid PQC endpoints" value={t.hybrid_confirmed} icon={ShieldCheck} />,
            <StatTile key="c" label="Average observed readiness" value={t.avg_score === null ? null : Math.round(t.avg_score)} unit="/100" icon={Gauge} />,
            <StatTile key="d" label="Average coverage" value={t.avg_coverage === null ? null : Math.round(t.avg_coverage)} format="percent" icon={Layers} />,
            <StatTile key="e" label="Benchmark runs" value={t.benchmark_runs} icon={Timer} />,
          ].map((tile, i) => (
            <StaggerItem key={i} className="bg-surface [&>div]:rounded-none [&>div]:border-0">
              {tile}
            </StaggerItem>
          ))}
        </Stagger>
        {d.has_demo_data ? <p className="mt-2 flex items-center gap-2 text-sm text-muted-foreground"><DemoBadge /> Totals include demo data.</p> : null}
      </section>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <Reveal delay={0.1} className="lg:col-span-7">
          <Panel title="Readiness picture" description="Observed readiness across your completed assessments." actions={demo} padding="lg" className="h-full">
            {t.completed_scans === 0 ? (
              <p className="text-sm text-muted-foreground">No assessment has completed yet.</p>
            ) : (
              <div className="grid grid-cols-1 items-center gap-8 md:grid-cols-[auto_minmax(0,1fr)]">
                <div className="flex flex-col items-center gap-4">
                  <ScoreRing
                    score={t.avg_score === null ? null : Math.round(t.avg_score)}
                    band="Average of completed scans"
                    size={168}
                  />
                  {t.avg_coverage !== null ? <CoverageMeter value={t.avg_coverage} /> : null}
                </div>
                <DistributionChart distribution={d.score_distribution} flat />
              </div>
            )}
          </Panel>
        </Reveal>

        <Reveal delay={0.15} className="lg:col-span-5">
          <Panel title="Recent assessments" actions={demo} padding="none" className="h-full">
            {d.recent_scans.length === 0 ? (
              <p className="px-5 pb-5 text-sm text-muted-foreground">No scans yet.</p>
            ) : (
              <ul className="mt-2 divide-y">
                {d.recent_scans.slice(0, 6).map((s) => (
                  <li key={s.id}>
                    <Link
                      href={`/assess/scans/${s.id}`}
                      className="flex min-h-14 items-center justify-between gap-3 px-5 py-3 transition-colors hover:bg-muted/50 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
                    >
                      <span className="min-w-0">
                        <span className="block truncate text-sm font-medium">{s.target}</span>
                        <span className="mt-1 flex flex-wrap items-center gap-1.5">
                          {s.status === "completed" ? <PqcStatusPill status={s.pqc_status} /> : <StatusPill tone="pending">{s.status}</StatusPill>}
                          {s.is_demo ? <DemoBadge /> : null}
                        </span>
                      </span>
                      <span className="shrink-0 text-right">
                        <span className="block font-display text-xl font-semibold tabular">{s.score ?? "—"}</span>
                        <span className="block text-xs text-muted-foreground">{formatRelative(s.created_at)}</span>
                      </span>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
            <div className="border-t p-3">
              <Link href="/assess/history" className="inline-flex min-h-11 items-center px-2 text-sm text-accent underline-offset-4 hover:underline">
                Open scan history
              </Link>
            </div>
          </Panel>
        </Reveal>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Panel title="Key exchange groups" description="Groups negotiated across scans." actions={demo}>
          <BarList ariaLabel="Key exchange group usage" items={d.group_usage.map((g) => ({ label: g.group, count: g.count }))} emptyText="No groups recorded yet." />
        </Panel>
        <Panel title="Certificate algorithms" description="Public key types seen on leaf certificates." actions={demo}>
          <BarList ariaLabel="Certificate algorithm usage" items={d.certificate_algorithms.map((c) => ({ label: c.algorithm, count: c.count }))} emptyText="No certificates recorded yet." />
        </Panel>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <Panel title="Recent technical findings" actions={demo} className="lg:col-span-7">
          {d.recent_findings.length === 0 ? (
            <p className="text-sm text-muted-foreground">No findings recorded.</p>
          ) : (
            <ul className="divide-y">
              {d.recent_findings.slice(0, 8).map((f, i) => (
                <li key={`${f.scan_id}-${f.id}-${i}`} className="py-3 first:pt-0 last:pb-0">
                  <Link href={`/assess/scans/${f.scan_id}`} className="group flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-lg focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring">
                    <SeverityBadge severity={f.severity} />
                    <span className="min-w-0 flex-1 text-sm group-hover:underline">{f.title}</span>
                    <span className="w-full truncate text-xs text-muted-foreground sm:w-auto">
                      {f.target} · <span className="font-mono">{f.id}</span>
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Panel>
        <Panel title="Activity" icon={Activity} actions={demo} className="lg:col-span-5">
          {d.activity.length === 0 ? (
            <p className="text-sm text-muted-foreground">Nothing has happened yet.</p>
          ) : (
            <ol className="space-y-3">
              {d.activity.slice(0, 8).map((a, i) => (
                <li key={`${a.created_at}-${i}`} className="flex gap-3 text-sm">
                  <span aria-hidden className="mt-2 size-1.5 shrink-0 rounded-full bg-primary-text/70" />
                  <span className="min-w-0 flex-1">
                    {a.summary}
                    <span className="block text-xs text-muted-foreground">{formatRelative(a.created_at)}</span>
                  </span>
                </li>
              ))}
            </ol>
          )}
        </Panel>
      </div>
    </>
  );
}

const CATEGORY_LABEL: Record<string, string> = {
  kem: "Key encapsulation",
  signature: "Signatures",
  key_agreement: "Key agreement",
  symmetric: "Symmetric",
  kdf: "Key derivation",
};

/** Counts of available algorithms per category. Exported for tests. */
export function algorithmCounts(algorithms: Capabilities["algorithms"]) {
  const map = new Map<string, { available: number; total: number }>();
  for (const a of algorithms) {
    const e = map.get(a.category) ?? { available: 0, total: 0 };
    e.total += 1;
    if (a.available) e.available += 1;
    map.set(a.category, e);
  }
  return [...map.entries()].map(([category, v]) => ({ category, label: CATEGORY_LABEL[category] ?? category, ...v }));
}

function EnginePanel({ caps, loading, offline }: { caps: Capabilities | null; loading: boolean; offline: boolean }) {
  return (
    <Panel title="Engine and capabilities" description="Cryptographic providers and algorithm availability on this machine.">
      {loading ? (
        <Skeleton className="h-24 rounded-2xl" />
      ) : offline || !caps ? (
        <p className="text-sm text-muted-foreground">The engine is not reachable, so capabilities cannot be shown.</p>
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div>
            <h3 className="mb-2 text-base">Providers</h3>
            <ul className="space-y-2.5">
              {caps.providers.map((p) => (
                <li key={p.id} className="flex flex-wrap items-center justify-between gap-2 text-sm">
                  <span>
                    {p.name} <span className="font-mono text-xs text-muted-foreground">{p.version.split(" ").slice(0, 2).join(" ")}</span>
                  </span>
                  <StatusPill tone={p.available ? "success" : "danger"}>{p.available ? "Available" : "Unavailable"}</StatusPill>
                </li>
              ))}
              <li className="text-xs text-muted-foreground">
                Scanner {caps.app.scanner_version}, mode {caps.app.mode}. TLS testing {caps.tls.available ? "available" : "unavailable"}.
              </li>
            </ul>
          </div>
          <div>
            <h3 className="mb-2 text-base">Algorithms available</h3>
            <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm">
              {algorithmCounts(caps.algorithms).map((c) => (
                <div key={c.category} className="flex items-baseline justify-between gap-2">
                  <dt className="text-muted-foreground">{c.label}</dt>
                  <dd className="font-mono tabular">
                    {c.available}/{c.total}
                  </dd>
                </div>
              ))}
            </dl>
          </div>
        </div>
      )}
    </Panel>
  );
}

function DashboardSkeleton() {
  return (
    <div className="space-y-6" aria-busy="true" aria-label="Loading dashboard">
      <Skeleton className="h-28 rounded-[20px]" />
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <Skeleton className="h-80 rounded-[20px] lg:col-span-7" />
        <Skeleton className="h-80 rounded-[20px] lg:col-span-5" />
      </div>
      <Skeleton className="h-48 rounded-[20px]" />
    </div>
  );
}
