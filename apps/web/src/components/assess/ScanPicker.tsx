"use client";

import { Radar } from "lucide-react";
import Link from "next/link";
import { EmptyState, ErrorState } from "@/components/lz/states";
import { Panel } from "@/components/lz/Panel";
import { buttonVariants } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import type { ScanListResponse, ScanSummary } from "@/lib/api/types";
import { formatRelative } from "@/lib/format";
import { cn } from "@/lib/utils";
import { DemoBadge, PqcStatusPill } from "./shared";
import { useQuery } from "./use-api";

/** Completed scans (most recent first), loaded once. */
export function useCompletedScans() {
  const q = useQuery<ScanListResponse>("/scans", { limit: 100, offset: 0 });
  const scans = q.data?.items.filter((s) => s.status === "completed") ?? null;
  return { scans, loading: q.loading, error: q.error, refetch: q.refetch };
}

/** Compact switcher shown once a scan is chosen. */
export function ScanSelect({
  scans,
  value,
  onChange,
  id = "scan-select",
}: {
  scans: ScanSummary[];
  value: string;
  onChange: (id: string) => void;
  id?: string;
}) {
  const known = scans.some((s) => s.id === value);
  return (
    <div className="flex flex-wrap items-center gap-3">
      <Label htmlFor={id} className="text-sm text-muted-foreground">
        Scan
      </Label>
      <Select value={value} onValueChange={onChange}>
        <SelectTrigger id={id} className="min-h-11 w-full max-w-md rounded-xl sm:w-[26rem]">
          <SelectValue placeholder="Choose a scan" />
        </SelectTrigger>
        <SelectContent>
          {!known ? <SelectItem value={value}>Current scan</SelectItem> : null}
          {scans.map((s) => (
            <SelectItem key={s.id} value={s.id}>
              {s.target} · {formatRelative(s.created_at)}
              {s.is_demo ? " · demo" : ""}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );
}

/** List of completed scans, each linking to `basePath?scan=id`. Shown when no scan is chosen. */
export function ScanPickerList({ basePath, noun }: { basePath: string; noun: string }) {
  const { scans, loading, error, refetch } = useCompletedScans();

  if (loading) {
    return (
      <div className="space-y-3" aria-busy="true" aria-label="Loading scans">
        <Skeleton className="h-16 rounded-2xl" />
        <Skeleton className="h-16 rounded-2xl" />
        <Skeleton className="h-16 rounded-2xl" />
      </div>
    );
  }
  if (error) return <ErrorState title="Could not load scans" error={error} onRetry={refetch} />;
  if (!scans || scans.length === 0) {
    return (
      <EmptyState
        icon={Radar}
        title="No completed scans yet"
        action={
          <Link href="/assess/scanner" className={cn(buttonVariants(), "min-h-11 px-4")}>
            Scan a website
          </Link>
        }
      >
        Scan a website first. The {noun} is built from a finished scan.
      </EmptyState>
    );
  }
  return (
    <Panel title="Choose a scan" description={`Pick a completed scan to see its ${noun}.`} padding="none">
      <ul className="mt-4 divide-y border-t">
        {scans.map((s) => (
          <li key={s.id}>
            <Link
              href={`${basePath}?scan=${encodeURIComponent(s.id)}`}
              className="flex min-h-14 flex-wrap items-center justify-between gap-x-4 gap-y-1 px-5 py-3 transition-colors hover:bg-muted/50 focus-visible:bg-muted/50 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
            >
              <span className="min-w-0">
                <span className="block truncate font-medium">{s.target}</span>
                <span className="block text-sm text-muted-foreground">{formatRelative(s.created_at)}</span>
              </span>
              <span className="flex flex-wrap items-center gap-2">
                {s.is_demo ? <DemoBadge /> : null}
                <PqcStatusPill status={s.pqc_status} />
                <span className="font-mono text-sm tabular">{s.score === null ? "—" : `${s.score}/100`}</span>
              </span>
            </Link>
          </li>
        ))}
      </ul>
    </Panel>
  );
}
