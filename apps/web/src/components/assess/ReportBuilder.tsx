"use client";

import { motion } from "motion/react";
import { FileDown, FileText, LoaderCircle, Lock, PenLine } from "lucide-react";
import Link from "next/link";
import { useId, useState } from "react";
import { PageHeader } from "@/components/lz/PageHeader";
import { Inset, Panel } from "@/components/lz/Panel";
import { EASE, Reveal, useReduced } from "@/components/lz/motion";
import { EmptyState, ErrorState } from "@/components/lz/states";
import { Button, buttonVariants } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { BenchmarkListResponse, ReportFormat, ReportKind, ReportListResponse } from "@/lib/api/types";
import { formatDateTime, formatRelative } from "@/lib/format";
import { cn } from "@/lib/utils";
import { fileSafe } from "./meta";
import { useCompletedScans } from "./ScanPicker";
import { DemoBadge } from "./shared";
import { useDownload, useQuery } from "./use-api";

type BuilderKind = ReportKind | "signature-verification";

interface KindSpec {
  id: BuilderKind;
  title: string;
  summary: string;
  subject: "scan" | "benchmark" | "none";
  formats: ReportFormat[];
  sections: string[];
}

export const REPORT_KINDS: KindSpec[] = [
  {
    id: "readiness",
    title: "Website quantum readiness",
    summary: "The observed readiness score and how it was calculated.",
    subject: "scan",
    formats: ["pdf", "json"],
    sections: ["Score, band and coverage", "Six category breakdown with evidence", "Every check with points awarded", "Unknowns and limitations", "Disclaimer on what the score does not mean"],
  },
  {
    id: "tls",
    title: "TLS security assessment",
    summary: "Probes, certificate, headers and findings from one scan.",
    subject: "scan",
    formats: ["pdf", "json", "csv"],
    sections: ["Negotiated groups and TLS versions", "Probe table with measured timings", "Certificate chain and verification", "HTTP security headers", "Findings with remediation (CSV: findings only)"],
  },
  {
    id: "migration",
    title: "Technical migration roadmap",
    summary: "Six stages of recommendations tied to findings.",
    subject: "scan",
    formats: ["pdf", "json", "csv"],
    sections: ["Discovery to validation stages", "Recommendations with priority and complexity", "Dependencies and compatibility notes", "Verification steps and references"],
  },
  {
    id: "consolidated",
    title: "Consolidated technical assessment",
    summary: "Readiness, TLS and migration in one document.",
    subject: "scan",
    formats: ["pdf", "json"],
    sections: ["Executive summary of observed results", "Readiness breakdown", "TLS assessment", "Migration roadmap", "Scan metadata and scanner version"],
  },
  {
    id: "benchmark",
    title: "Cryptographic benchmark",
    summary: "Measured timings and sizes from one benchmark run.",
    subject: "benchmark",
    formats: ["pdf", "json", "csv"],
    sections: ["Run configuration and environment", "Timing statistics per operation", "Measured key, ciphertext and signature sizes", "Reference sizes from the standards", "Measurement notes"],
  },
  {
    id: "signature-verification",
    title: "Digital signature verification",
    summary: "A record of one verification result.",
    subject: "none",
    formats: ["pdf"],
    sections: ["Verification result and reason", "Algorithm and public key fingerprint", "Message hash", "File name, if any"],
  },
];

const FORMAT_LABEL: Record<ReportFormat, string> = { pdf: "PDF", json: "JSON", csv: "CSV" };

export function ReportBuilder() {
  const uid = useId();
  const reduce = useReduced();
  const [kindId, setKindId] = useState<BuilderKind>("readiness");
  const [format, setFormat] = useState<ReportFormat>("pdf");
  const [scanId, setScanId] = useState<string>("");
  const [benchId, setBenchId] = useState<string>("");
  const spec = REPORT_KINDS.find((k) => k.id === kindId)!;

  const scansQ = useCompletedScans();
  const benchQ = useQuery<BenchmarkListResponse>("/benchmarks", { limit: 100, offset: 0 });
  const recent = useQuery<ReportListResponse>("/reports");
  const { busy, run } = useDownload(recent.refetch);

  const benchmarks = benchQ.data?.items.filter((b) => b.status === "completed") ?? [];
  const scans = scansQ.scans ?? [];
  const subjectId = spec.subject === "scan" ? scanId || scans[0]?.id : spec.subject === "benchmark" ? benchId || benchmarks[0]?.id : undefined;
  const effectiveFormat = spec.formats.includes(format) ? format : spec.formats[0];
  const scan = scans.find((s) => s.id === subjectId);

  function pick(id: BuilderKind) {
    setKindId(id);
    const next = REPORT_KINDS.find((k) => k.id === id)!;
    if (!next.formats.includes(format)) setFormat(next.formats[0]);
  }

  async function generate() {
    if (!subjectId || spec.subject === "none") return;
    const label = spec.subject === "scan" ? fileSafe(scan?.host ?? subjectId) : subjectId.slice(0, 8);
    await run(
      "generate",
      `/reports/${spec.id}/${encodeURIComponent(subjectId)}`,
      { format: effectiveFormat },
      `latticezero-${spec.id}-${label}.${effectiveFormat}`,
    );
  }

  const loadingSubjects = (spec.subject === "scan" && scansQ.loading) || (spec.subject === "benchmark" && benchQ.loading);
  const noSubjects =
    !loadingSubjects &&
    ((spec.subject === "scan" && scans.length === 0) || (spec.subject === "benchmark" && benchmarks.length === 0));

  return (
    <>
      <PageHeader title="Reports" description="Download readiness, TLS, migration and benchmark reports." />

      <Reveal delay={0.05}>
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.05fr)]">
          <Panel title="1. Choose a report" padding="md">
            <RadioGroup value={kindId} onValueChange={(v) => pick(v as BuilderKind)} aria-label="Report type" className="gap-0 divide-y rounded-2xl border">
              {REPORT_KINDS.map((k) => (
                <Label
                  key={k.id}
                  htmlFor={`${uid}-${k.id}`}
                  className={cn(
                    "flex min-h-14 cursor-pointer items-start gap-3 px-4 py-3.5 transition-colors first:rounded-t-2xl last:rounded-b-2xl hover:bg-muted/50",
                    kindId === k.id && "bg-primary/8",
                  )}
                >
                  <RadioGroupItem id={`${uid}-${k.id}`} value={k.id} className="mt-1 size-5" />
                  <span className="space-y-0.5">
                    <span className="block text-sm font-medium">{k.title}</span>
                    <span className="block text-sm font-normal text-muted-foreground">{k.summary}</span>
                  </span>
                </Label>
              ))}
            </RadioGroup>
          </Panel>

          <div className="space-y-6">
            <Panel title={`2. ${spec.title}`} description="Choose what to include and download.">
              {spec.subject === "none" ? (
                <div className="space-y-3">
                  <p className="text-sm text-muted-foreground">
                    This report is generated from a verification you just ran, so it is created in the signatures lab.
                  </p>
                  <Link href="/lab/signatures" className={cn(buttonVariants(), "min-h-11 px-4")}>
                    <PenLine aria-hidden /> Open the signatures lab
                  </Link>
                </div>
              ) : loadingSubjects ? (
                <Skeleton className="h-24 rounded-2xl" />
              ) : noSubjects ? (
                <EmptyState icon={FileText} title={spec.subject === "scan" ? "No completed scans" : "No completed benchmark runs"} className="py-8"
                  action={
                    <Link href={spec.subject === "scan" ? "/assess/scanner" : "/research/benchmarks"} className={cn(buttonVariants({ variant: "outline" }), "min-h-11 px-4")}>
                      {spec.subject === "scan" ? "Scan a website" : "Run a benchmark"}
                    </Link>
                  }
                >
                  {spec.subject === "scan" ? "A report is built from a finished scan." : "A report is built from a finished benchmark run."}
                </EmptyState>
              ) : (
                <div className="space-y-5">
                  <div className="space-y-1.5">
                    <Label htmlFor={`${uid}-subject`}>{spec.subject === "scan" ? "Scan" : "Benchmark run"}</Label>
                    <Select
                      value={subjectId ?? ""}
                      onValueChange={(v) => (spec.subject === "scan" ? setScanId(v) : setBenchId(v))}
                    >
                      <SelectTrigger id={`${uid}-subject`} className="min-h-11 w-full rounded-xl">
                        <SelectValue placeholder="Choose" />
                      </SelectTrigger>
                      <SelectContent>
                        {spec.subject === "scan"
                          ? scans.map((s) => (
                              <SelectItem key={s.id} value={s.id}>
                                {s.target} · {formatRelative(s.created_at)}
                                {s.is_demo ? " · demo" : ""}
                              </SelectItem>
                            ))
                          : benchmarks.map((b) => (
                              <SelectItem key={b.id} value={b.id}>
                                {b.category}: {b.algorithms.slice(0, 3).join(", ")}
                                {b.algorithms.length > 3 ? "…" : ""} · {formatRelative(b.created_at)}
                                {b.is_demo ? " · demo" : ""}
                              </SelectItem>
                            ))}
                      </SelectContent>
                    </Select>
                  </div>

                  <fieldset className="space-y-1.5">
                    <legend className="text-sm font-medium">Format</legend>
                    <div role="radiogroup" aria-label="Format" className="flex flex-wrap gap-2">
                      {spec.formats.map((f) => (
                        <button
                          key={f}
                          type="button"
                          role="radio"
                          aria-checked={effectiveFormat === f}
                          onClick={() => setFormat(f)}
                          className={cn(
                            "min-h-11 min-w-20 rounded-full border px-4 text-sm transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring",
                            effectiveFormat === f ? "border-primary/50 bg-primary/15 font-medium text-primary-text" : "border-border bg-surface-2 text-muted-foreground hover:text-foreground",
                          )}
                        >
                          {FORMAT_LABEL[f]}
                        </button>
                      ))}
                    </div>
                  </fieldset>

                  <div>
                    <Button type="button" size="lg" className="min-h-11 px-5" disabled={!subjectId || busy !== null} aria-busy={busy === "generate"} onClick={generate}>
                      {busy === "generate" ? <LoaderCircle className="animate-spin" aria-hidden /> : <FileDown aria-hidden />}
                      {busy === "generate" ? "Generating…" : `Download ${FORMAT_LABEL[effectiveFormat]}`}
                    </Button>
                    <div role="status" aria-live="polite" className="mt-3 min-h-5">
                      {busy === "generate" ? (
                        <div>
                          <span className="sr-only">Generating the report</span>
                          <div className="h-1.5 w-full max-w-xs overflow-hidden rounded-full bg-muted" aria-hidden>
                            <motion.div
                              className="h-full w-1/3 rounded-full bg-brand-gradient"
                              animate={reduce ? undefined : { x: ["-100%", "300%"] }}
                              transition={{ duration: 1.2, ease: EASE, repeat: Infinity }}
                            />
                          </div>
                        </div>
                      ) : null}
                    </div>
                  </div>
                </div>
              )}
            </Panel>

            <Panel title="What is inside" icon={FileText}>
              <ul className="space-y-2 text-sm text-muted-foreground">
                {spec.sections.map((s) => (
                  <li key={s} className="flex gap-2.5">
                    <span aria-hidden className="mt-2 size-1.5 shrink-0 rounded-full bg-primary-text/70" />
                    {s}
                  </li>
                ))}
              </ul>
              <Inset className="mt-4 flex items-start gap-3">
                <Lock className="mt-0.5 size-4 shrink-0 text-primary-text" aria-hidden />
                <p className="text-sm text-muted-foreground">
                  Reports never include private keys, shared secrets or plaintext. They hold measured results and public metadata only.
                </p>
              </Inset>
              {scan?.is_demo && spec.subject === "scan" ? (
                <p className="mt-3 flex items-center gap-2 text-sm text-muted-foreground">
                  <DemoBadge /> This report would describe demo data.
                </p>
              ) : null}
            </Panel>
          </div>
        </div>
      </Reveal>

      <div className="mt-6">
        <RecentReports q={recent} />
      </div>
    </>
  );
}

function RecentReports({ q }: { q: ReturnType<typeof useQuery<ReportListResponse>> }) {
  return (
    <Panel title="Recent reports" description="A log of reports generated on this machine. Only metadata is stored, not the files." padding="none">
      <div className="mt-4 border-t">
        {q.loading ? (
          <div className="p-5">
            <Skeleton className="h-24 rounded-2xl" />
          </div>
        ) : q.error ? (
          <div className="p-5">
            <ErrorState title="Could not load recent reports" error={q.error} onRetry={q.refetch} />
          </div>
        ) : !q.data || q.data.items.length === 0 ? (
          <p className="px-5 py-8 text-sm text-muted-foreground">No reports yet. Generated reports are listed here.</p>
        ) : (
          <div className="scrollbar-thin overflow-x-auto">
            <Table>
              <caption className="sr-only">Recently generated reports</caption>
              <TableHeader>
                <TableRow>
                  <TableHead scope="col" className="pl-5">Report</TableHead>
                  <TableHead scope="col">Type</TableHead>
                  <TableHead scope="col">Format</TableHead>
                  <TableHead scope="col" className="pr-5">Generated</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {q.data.items.slice(0, 15).map((r) => (
                  <TableRow key={r.id}>
                    <TableHead scope="row" className="max-w-[22rem] pl-5 font-normal whitespace-normal text-foreground">{r.title}</TableHead>
                    <TableCell className="text-sm text-muted-foreground">{REPORT_KINDS.find((k) => k.id === r.kind)?.title ?? r.kind}</TableCell>
                    <TableCell className="font-mono text-xs">{r.format.toUpperCase()}</TableCell>
                    <TableCell className="pr-5 text-sm whitespace-nowrap text-muted-foreground">{formatDateTime(r.created_at)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </div>
    </Panel>
  );
}
