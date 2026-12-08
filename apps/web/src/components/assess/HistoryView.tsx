"use client";

import { ArrowDown, ArrowUp, ChevronLeft, ChevronRight, History, Search, Trash2 } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { toast } from "sonner";
import { StatusPill, type StatusTone } from "@/components/lz/badges";
import { PageHeader } from "@/components/lz/PageHeader";
import { Panel } from "@/components/lz/Panel";
import { Reveal } from "@/components/lz/motion";
import { EmptyState, ErrorState } from "@/components/lz/states";
import { Button, buttonVariants } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api/client";
import { useCapabilities } from "@/lib/api/hooks";
import type { DeletedCountResponse, JobStatus, ScanListResponse, ScanSummary } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";
import { cn } from "@/lib/utils";
import { bandLabel, filterAndSortScans, SCAN_STATUS_TEXT, type SortKey } from "./meta";
import { ConfirmDialog, DemoBadge, PqcStatusPill } from "./shared";
import { errorMessage, useQuery } from "./use-api";

const PAGE_SIZE = 20;

const STATUS_TONE: Record<JobStatus, StatusTone> = {
  queued: "pending",
  running: "pending",
  completed: "success",
  failed: "danger",
  cancelled: "neutral",
};

export function HistoryView() {
  const caps = useCapabilities();

  if (!caps.loading && caps.data && !caps.data.features.scan_history) {
    return (
      <>
        <PageHeader title="Scan history" description="Every website scan you ran, with its score and PQC status." />
        <EmptyState icon={History} title="Scan history is turned off in public mode">
          This deployment does not keep scan results. Each scan is available only while you have its result page open.
        </EmptyState>
      </>
    );
  }
  return <HistoryList />;
}

function HistoryList() {
  const [offset, setOffset] = useState(0);
  const [query, setQuery] = useState("");
  const [sortKey, setSortKey] = useState<SortKey>("created_at");
  const [dir, setDir] = useState<"asc" | "desc">("desc");
  const [toDelete, setToDelete] = useState<ScanSummary | null>(null);
  const [confirmAll, setConfirmAll] = useState(false);
  const [busy, setBusy] = useState(false);
  const { data, error, loading, refetch } = useQuery<ScanListResponse>("/scans", { limit: PAGE_SIZE, offset });

  const total = data?.total ?? 0;
  // The API purges only non-demo scans. When the whole list is on this page we know exactly;
  // otherwise assume some exist on other pages.
  const hasPurgeable = data ? data.items.some((s) => !s.is_demo) || data.total > data.items.length : false;
  const rows = data ? filterAndSortScans(data.items, query, sortKey, dir) : [];

  function sortBy(k: SortKey) {
    if (k === sortKey) setDir((d) => (d === "asc" ? "desc" : "asc"));
    else {
      setSortKey(k);
      setDir(k === "target" || k === "status" || k === "pqc_status" ? "asc" : "desc");
    }
  }

  async function deleteOne() {
    if (!toDelete) return;
    setBusy(true);
    try {
      await api.del(`/scans/${encodeURIComponent(toDelete.id)}`);
      toast.success(`Deleted the scan of ${toDelete.target}`);
      setToDelete(null);
      if (data && data.items.length === 1 && offset > 0) setOffset(Math.max(0, offset - PAGE_SIZE));
      else refetch();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  async function deleteAll() {
    setBusy(true);
    try {
      const res = await api.del<DeletedCountResponse>("/scans");
      toast.success(`Deleted ${res?.deleted ?? 0} scan${res?.deleted === 1 ? "" : "s"}`);
      setConfirmAll(false);
      if (offset === 0) refetch();
      else setOffset(0);
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PageHeader
        title="Scan history"
        description="Every website scan you ran, with its score and PQC status."
        actions={
          <>
            <Link href="/assess/scanner" className={cn(buttonVariants(), "min-h-11 px-4")}>
              New scan
            </Link>
            <Button
              type="button"
              variant="destructive"
              className="min-h-11 px-4"
              disabled={total === 0 || !hasPurgeable}
              title={total > 0 && !hasPurgeable ? "Only demo scans are stored. Demo data is removed from the dashboard." : undefined}
              onClick={() => setConfirmAll(true)}
            >
              <Trash2 aria-hidden /> Delete all history
            </Button>
          </>
        }
      />

      <Reveal delay={0.05}>
        {loading ? (
          <div className="space-y-3" aria-busy="true" aria-label="Loading history">
            <Skeleton className="h-12 rounded-2xl" />
            <Skeleton className="h-64 rounded-[20px]" />
          </div>
        ) : error || !data ? (
          <ErrorState title="Could not load scan history" error={error} onRetry={refetch} />
        ) : total === 0 ? (
          <EmptyState
            icon={History}
            title="No scans yet"
            action={
              <Link href="/assess/scanner" className={cn(buttonVariants(), "min-h-11 px-4")}>
                Scan a website
              </Link>
            }
          >
            Finished scans appear here so you can compare them over time.
          </EmptyState>
        ) : (
          <Panel padding="none">
            <div className="flex flex-wrap items-end justify-between gap-3 p-5">
              <div className="w-full max-w-sm space-y-1.5">
                <Label htmlFor="history-search" className="text-sm text-muted-foreground">
                  Search this page
                </Label>
                <div className="relative">
                  <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden />
                  <Input
                    id="history-search"
                    type="search"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder="Target, status or band"
                    className="h-11 pl-9"
                  />
                </div>
              </div>
              <p className="text-sm text-muted-foreground" role="status" aria-live="polite">
                {query ? `${rows.length} of ${data.items.length} on this page match` : `${offset + 1}–${offset + data.items.length} of ${total}`}
              </p>
            </div>

            {rows.length === 0 ? (
              <p className="border-t px-5 py-10 text-center text-sm text-muted-foreground">No scans on this page match &ldquo;{query}&rdquo;.</p>
            ) : (
              <>
                <DesktopTable rows={rows} sortKey={sortKey} dir={dir} onSort={sortBy} onDelete={setToDelete} />
                <MobileList rows={rows} onDelete={setToDelete} />
              </>
            )}

            <nav aria-label="Pagination" className="flex items-center justify-between gap-3 border-t p-4">
              <Button
                type="button"
                variant="outline"
                className="min-h-11 px-4"
                disabled={offset === 0}
                onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
              >
                <ChevronLeft aria-hidden /> Previous
              </Button>
              <span className="text-sm text-muted-foreground tabular">
                Page {Math.floor(offset / PAGE_SIZE) + 1} of {Math.max(1, Math.ceil(total / PAGE_SIZE))}
              </span>
              <Button
                type="button"
                variant="outline"
                className="min-h-11 px-4"
                disabled={offset + PAGE_SIZE >= total}
                onClick={() => setOffset(offset + PAGE_SIZE)}
              >
                Next <ChevronRight aria-hidden />
              </Button>
            </nav>
          </Panel>
        )}
      </Reveal>

      <p className="mt-4 text-sm text-muted-foreground">
        Scans are kept for the retention period you set.{" "}
        <Link href="/settings" className="text-accent underline-offset-4 hover:underline">
          Change retention in Settings
        </Link>
        .
      </p>

      <ConfirmDialog
        open={toDelete !== null}
        onOpenChange={(o) => !o && setToDelete(null)}
        title="Delete this scan?"
        description={
          <>
            The scan of <span className="font-mono">{toDelete?.target}</span> and its findings will be removed. This cannot be undone.
          </>
        }
        confirmLabel="Delete scan"
        busy={busy}
        onConfirm={deleteOne}
      />
      <ConfirmDialog
        open={confirmAll}
        onOpenChange={setConfirmAll}
        title="Delete all scan history?"
        description="All of your scans will be permanently removed. This cannot be undone. Demo data is not affected; remove it from the dashboard."
        confirmLabel="Delete all history"
        busy={busy}
        onConfirm={deleteAll}
      />
    </>
  );
}

function SortHead({ label, k, sortKey, dir, onSort, className }: { label: string; k: SortKey; sortKey: SortKey; dir: "asc" | "desc"; onSort: (k: SortKey) => void; className?: string }) {
  const active = sortKey === k;
  const Icon = dir === "asc" ? ArrowUp : ArrowDown;
  return (
    <TableHead scope="col" aria-sort={active ? (dir === "asc" ? "ascending" : "descending") : "none"} className={className}>
      <button
        type="button"
        onClick={() => onSort(k)}
        className="-mx-2 inline-flex min-h-11 items-center gap-1.5 rounded-lg px-2 font-medium hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring"
      >
        {label}
        {active ? <Icon className="size-3.5" aria-hidden /> : null}
      </button>
    </TableHead>
  );
}

function DesktopTable({ rows, sortKey, dir, onSort, onDelete }: { rows: ScanSummary[]; sortKey: SortKey; dir: "asc" | "desc"; onSort: (k: SortKey) => void; onDelete: (s: ScanSummary) => void }) {
  return (
    <div className="hidden border-t md:block">
      <Table>
        <caption className="sr-only">Scan history</caption>
        <TableHeader>
          <TableRow>
            <SortHead label="Target" k="target" {...{ sortKey, dir, onSort }} className="pl-5" />
            <SortHead label="Status" k="status" {...{ sortKey, dir, onSort }} />
            <SortHead label="PQC status" k="pqc_status" {...{ sortKey, dir, onSort }} />
            <SortHead label="Score" k="score" {...{ sortKey, dir, onSort }} />
            <SortHead label="Coverage" k="coverage" {...{ sortKey, dir, onSort }} />
            <TableHead scope="col">Band</TableHead>
            <SortHead label="Date" k="created_at" {...{ sortKey, dir, onSort }} />
            <TableHead scope="col" className="pr-5 text-right">
              Actions
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((s) => (
            <TableRow key={s.id}>
              <TableHead scope="row" className="max-w-[14rem] pl-5 font-normal whitespace-normal">
                <Link href={`/assess/scans/${s.id}`} className="block truncate font-medium text-foreground hover:underline" title={s.target}>
                  {s.target}
                </Link>
                {s.is_demo ? <DemoBadge className="mt-1" /> : null}
              </TableHead>
              <TableCell>
                <StatusPill tone={STATUS_TONE[s.status]}>{SCAN_STATUS_TEXT[s.status]}</StatusPill>
              </TableCell>
              <TableCell>{s.pqc_status ? <PqcStatusPill status={s.pqc_status} /> : <span className="text-muted-foreground">—</span>}</TableCell>
              <TableCell className="font-mono tabular">{s.score ?? "—"}</TableCell>
              <TableCell className="font-mono tabular">{s.coverage === null ? "—" : `${Math.round(s.coverage)}%`}</TableCell>
              <TableCell className="text-sm">{bandLabel(s.band) ?? "—"}</TableCell>
              <TableCell className="text-sm whitespace-nowrap text-muted-foreground">{formatDateTime(s.created_at)}</TableCell>
              <TableCell className="pr-5">
                <RowActions scan={s} onDelete={onDelete} />
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

function RowActions({ scan: s, onDelete }: { scan: ScanSummary; onDelete: (s: ScanSummary) => void }) {
  return (
    <div className="flex items-center justify-end gap-1.5">
      <Link href={`/assess/scans/${s.id}`} className={cn(buttonVariants({ variant: "outline", size: "sm" }), "min-h-11 px-3 sm:min-h-9")}>
        View<span className="sr-only"> scan of {s.target}</span>
      </Link>
      <Button
        type="button"
        variant="ghost"
        size="icon-sm"
        className="size-11 sm:size-9"
        aria-label={`Delete scan of ${s.target}`}
        onClick={() => onDelete(s)}
      >
        <Trash2 aria-hidden />
      </Button>
    </div>
  );
}

function MobileList({ rows, onDelete }: { rows: ScanSummary[]; onDelete: (s: ScanSummary) => void }) {
  return (
    <ul className="divide-y border-t md:hidden" aria-label="Scan history">
      {rows.map((s) => (
        <li key={s.id} className="space-y-3 p-4">
          <div className="flex items-start justify-between gap-3">
            <Link href={`/assess/scans/${s.id}`} className="min-w-0 font-medium break-all hover:underline">
              {s.target}
            </Link>
            {s.is_demo ? <DemoBadge /> : null}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <StatusPill tone={STATUS_TONE[s.status]}>{SCAN_STATUS_TEXT[s.status]}</StatusPill>
            {s.pqc_status ? <PqcStatusPill status={s.pqc_status} /> : null}
          </div>
          <p className="text-sm text-muted-foreground">
            Score <span className="font-mono text-foreground">{s.score ?? "—"}</span> · Coverage{" "}
            <span className="font-mono text-foreground">{s.coverage === null ? "—" : `${Math.round(s.coverage)}%`}</span>
            {bandLabel(s.band) ? ` · ${bandLabel(s.band)}` : ""} · {formatDateTime(s.created_at)}
          </p>
          <RowActions scan={s} onDelete={onDelete} />
        </li>
      ))}
    </ul>
  );
}
