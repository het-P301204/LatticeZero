"use client";

import { motion } from "motion/react";
import { ArrowRight, FileDown, Gauge, Route, ScanSearch } from "lucide-react";
import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import { PageHeader } from "@/components/lz/PageHeader";
import { Panel } from "@/components/lz/Panel";
import { Reveal, Stagger, StaggerItem, useReduced, EASE } from "@/components/lz/motion";
import { ScoreRing } from "@/components/lz/ScoreRing";
import { EmptyState, ErrorState } from "@/components/lz/states";
import { StatusPill } from "@/components/lz/badges";
import { buttonVariants } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { api, isApiError } from "@/lib/api/client";
import type { Scan } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";
import { cn } from "@/lib/utils";
import { FindingsList } from "./FindingsList";
import { fileSafe, isActiveStatus, pqcInfo } from "./meta";
import { ProbingPanel } from "./ProbingPanel";
import {
  AuthenticationPanel,
  CertificatePanel,
  HttpPanel,
  HybridGroupMatrix,
  KeyExchangePanel,
  LimitationsPanel,
  ProbesTable,
  TlsVersionMatrix,
} from "./scan-parts";
import { DemoBadge, DownloadActions, PqcStatusPill, type DownloadItem } from "./shared";
import { errorMessage, useQuery } from "./use-api";

/** Poll every second until the scan reaches a terminal state. */
function pollScan(scan: Scan): number | null {
  return isActiveStatus(scan.status) ? 1000 : null;
}

export function ScanView({ id }: { id: string }) {
  const { data: scan, error, loading, refetch } = useQuery<Scan>(`/scans/${encodeURIComponent(id)}`, undefined, pollScan);
  const [cancelling, setCancelling] = useState(false);
  const headlineRef = useRef<HTMLDivElement>(null);
  const prevStatus = useRef<string | null>(null);

  // Move focus to the result when a running scan completes, so keyboard and screen-reader users land on it.
  useEffect(() => {
    if (!scan) return;
    if (prevStatus.current && isActiveStatus(prevStatus.current) && !isActiveStatus(scan.status)) {
      headlineRef.current?.focus();
    }
    prevStatus.current = scan.status;
  }, [scan]);

  async function cancel() {
    setCancelling(true);
    try {
      await api.post(`/scans/${encodeURIComponent(id)}/cancel`);
      toast.success("Scan cancelled");
      refetch();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setCancelling(false);
    }
  }

  const title = "Scan result";

  if (loading && !scan) {
    return (
      <>
        <PageHeader title={title} description="Loading the scan." />
        <div className="space-y-4" aria-busy="true" aria-label="Loading scan">
          <Skeleton className="h-56 rounded-[20px]" />
          <Skeleton className="h-40 rounded-[20px]" />
        </div>
      </>
    );
  }

  if (!scan) {
    const notFound = isApiError(error) && error.status === 404;
    return (
      <>
        <PageHeader title={title} description="Findings, probes and readiness for a single scan." />
        {notFound ? (
          <EmptyState
            icon={ScanSearch}
            title="Scan not found"
            action={
              <Link href="/assess/history" className={cn(buttonVariants({ variant: "outline" }), "min-h-11 px-4")}>
                Open scan history
              </Link>
            }
          >
            It may have been deleted or its retention period may have passed.
          </EmptyState>
        ) : (
          <ErrorState title="Could not load this scan" error={error} onRetry={refetch} />
        )}
      </>
    );
  }

  const active = isActiveStatus(scan.status);
  const completed = scan.status === "completed";

  return (
    <>
      <PageHeader
        title={title}
        description={
          <span className="inline-flex flex-wrap items-center gap-x-3 gap-y-1">
            <span className="font-mono break-all text-foreground">{scan.target}</span>
            {scan.is_demo ? <DemoBadge /> : null}
          </span>
        }
        actions={
          completed ? (
            <>
              <Link href={`/assess/readiness?scan=${scan.id}`} className={cn(buttonVariants({ variant: "outline" }), "min-h-11 px-4")}>
                <Gauge aria-hidden /> Readiness breakdown
              </Link>
              <Link href={`/assess/roadmap?scan=${scan.id}`} className={cn(buttonVariants({ variant: "outline" }), "min-h-11 px-4")}>
                <Route aria-hidden /> Migration roadmap
              </Link>
            </>
          ) : null
        }
      />

      {error && scan ? (
        <ErrorState className="mb-4" title="Could not refresh this scan" error={error} onRetry={refetch} />
      ) : null}

      {active ? (
        <Reveal delay={0.05}>
          <ProbingPanel
            host={scan.host}
            status={scan.status as "queued" | "running"}
            since={scan.started_at ?? scan.created_at}
            onCancel={cancel}
            cancelling={cancelling}
          />
        </Reveal>
      ) : null}

      {scan.status === "failed" || scan.status === "cancelled" ? (
        <Reveal delay={0.05}>
          <Panel padding="lg" title={scan.status === "failed" ? "The scan failed" : "The scan was cancelled"}>
            <div ref={headlineRef} tabIndex={-1} className="space-y-3 outline-none">
              <StatusPill tone={scan.status === "failed" ? "danger" : "neutral"}>
                {scan.status === "failed" ? "Failed" : "Cancelled"}
              </StatusPill>
              <p className="max-w-[65ch] text-sm text-muted-foreground">
                {scan.error ?? (scan.status === "failed" ? "No reason was recorded." : "You cancelled this scan before it finished.")}
              </p>
              <Link href="/assess/scanner" className={cn(buttonVariants(), "min-h-11 px-4")}>
                Scan again
              </Link>
            </div>
          </Panel>
        </Reveal>
      ) : null}

      {completed ? <CompletedScan scan={scan} headlineRef={headlineRef} /> : null}
    </>
  );
}

function CompletedScan({ scan, headlineRef }: { scan: Scan; headlineRef: React.RefObject<HTMLDivElement | null> }) {
  const info = pqcInfo(scan.pqc_status);
  const r = scan.readiness;
  const base = fileSafe(scan.host);
  const exports: DownloadItem[] = [
    { key: "json", label: "Export JSON", path: `/scans/${scan.id}/export`, params: { format: "json" }, filename: `latticezero-${base}.json` },
    { key: "csv", label: "Export findings CSV", path: `/scans/${scan.id}/export`, params: { format: "csv" }, filename: `latticezero-${base}-findings.csv` },
  ];
  const reports: DownloadItem[] = (
    [
      ["readiness", "Readiness PDF"],
      ["tls", "TLS assessment PDF"],
      ["migration", "Migration roadmap PDF"],
      ["consolidated", "Consolidated PDF"],
    ] as const
  ).map(([kind, label]) => ({
    key: kind,
    label,
    path: `/reports/${kind}/${scan.id}`,
    params: { format: "pdf" },
    filename: `latticezero-${kind}-${base}.pdf`,
    icon: FileDown,
  }));

  return (
    <div className="space-y-6">
      <Reveal delay={0.05}>
        <section
          aria-labelledby="headline"
          className="grid grid-cols-1 gap-8 rounded-[20px] border bg-surface p-6 sm:p-8 lg:grid-cols-[minmax(0,1fr)_auto] lg:items-center"
        >
          <div ref={headlineRef} tabIndex={-1} className="min-w-0 space-y-4 outline-none">
            <div className="flex flex-wrap items-center gap-2">
              <PqcStatusPill status={scan.pqc_status} />
              <span className="text-sm text-muted-foreground">Scanned {formatDateTime(scan.finished_at ?? scan.created_at)}</span>
            </div>
            <h2 id="headline" className="text-[clamp(1.5rem,1.1rem+1.4vw,2.25rem)] leading-tight">
              {info?.headline ?? "No post-quantum status was determined"}
            </h2>
            <p className="max-w-[60ch] text-base text-muted-foreground">{info?.detail}</p>
            <p className="max-w-[60ch] text-sm text-muted-foreground">
              This describes the tested conditions only. It is an observed readiness result, not a statement that the site is quantum-safe.
            </p>
          </div>
          {r ? (
            <div className="flex flex-wrap items-center gap-6 lg:flex-col lg:gap-4">
              <ScoreRing score={r.score} max={r.max_score} band={r.band.label} size={176} />
              <CoverageMeter value={r.coverage} />
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">No readiness score was calculated for this scan.</p>
          )}
        </section>
      </Reveal>

      <Stagger delay={0.1} className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <StaggerItem>
          <KeyExchangePanel tls={scan.tls} />
        </StaggerItem>
        <StaggerItem>
          <AuthenticationPanel tls={scan.tls} />
        </StaggerItem>
      </Stagger>

      <Panel title="Protocol support" description="Which TLS versions and hybrid groups the server accepted in the probes.">
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div>
            <h3 className="mb-3 text-base">TLS versions</h3>
            {scan.tls ? <TlsVersionMatrix versions={scan.tls.versions} /> : <p className="text-sm text-muted-foreground">Not tested.</p>}
          </div>
          <div>
            <h3 className="mb-3 text-base">Hybrid groups</h3>
            {scan.tls ? <HybridGroupMatrix groups={scan.tls.hybrid_groups} /> : <p className="text-sm text-muted-foreground">Not tested.</p>}
          </div>
        </div>
      </Panel>

      <ProbesTable probes={scan.probes} />
      <CertificatePanel tls={scan.tls} />
      <HttpPanel http={scan.http} />
      <FindingsList findings={scan.findings} />
      <LimitationsPanel scan={scan} />

      <Panel title="Export and reports" description="Exports contain scan data only. Reports never include keys, secrets or plaintext.">
        <div className="space-y-4">
          <div>
            <h3 className="mb-2 text-sm font-medium">Data</h3>
            <DownloadActions items={exports} />
          </div>
          <div>
            <h3 className="mb-2 text-sm font-medium">PDF reports</h3>
            <DownloadActions items={reports} />
          </div>
          <Link
            href={`/reports`}
            className="inline-flex min-h-11 items-center gap-1.5 text-sm text-accent underline-offset-4 hover:underline"
          >
            More report options <ArrowRight className="size-4" aria-hidden />
          </Link>
        </div>
      </Panel>
    </div>
  );
}

/** Coverage = share of the score's checks that could actually be observed. Labelled text plus bar. */
export function CoverageMeter({ value, className }: { value: number; className?: string }) {
  const reduce = useReduced();
  const pct = Math.max(0, Math.min(100, value));
  return (
    <div className={cn("w-44", className)}>
      <div className="flex items-baseline justify-between text-sm">
        <span className="text-muted-foreground">Coverage</span>
        <span className="font-mono tabular">{Math.round(pct)}%</span>
      </div>
      <div
        role="meter"
        aria-label="Coverage: share of checks that could be observed"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.round(pct)}
        className="mt-1.5 h-2 overflow-hidden rounded-full bg-muted"
      >
        <motion.div
          className="h-full origin-left rounded-full bg-brand-gradient"
          style={{ width: `${pct}%` }}
          initial={reduce ? false : { scaleX: 0 }}
          animate={{ scaleX: 1 }}
          transition={{ duration: 0.8, ease: EASE, delay: 0.2 }}
        />
      </div>
      <p className="mt-1.5 text-xs text-muted-foreground">Share of checks the scanner could observe.</p>
    </div>
  );
}
