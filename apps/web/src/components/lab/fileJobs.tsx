"use client";

import { motion } from "motion/react";
import { FileIcon, ShieldCheck, X } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { CopyButton, DownloadButton } from "@/components/lz/CryptoBlock";
import { SizeBadge, StatusPill, TimingBadge } from "@/components/lz/badges";
import { EASE, useReduced } from "@/components/lz/motion";
import type { FileDecryptResult, FileEncryptResult } from "@/lib/api/types";
import { formatBytes } from "@/lib/format";
import { cn } from "@/lib/utils";
import { ErrorNote } from "./errors";
import { uploadForm } from "./http";

export type JobStatus = "queued" | "uploading" | "processing" | "done" | "error" | "cancelled";

export interface Job<R> {
  id: string;
  file: File;
  status: JobStatus;
  /** 0..1 upload progress. */
  progress: number;
  result?: R;
  blob?: Blob;
  filename?: string | null;
  error?: unknown;
}

let jobCounter = 0;

/**
 * Sequential upload queue. Each file is its own request via XMLHttpRequest (progress + cancel).
 * Results hold their Blob in memory until removed; downloads use short-lived object URLs.
 */
export function useFileJobs<R>(endpoint: string, buildForm: (file: File) => FormData) {
  const [jobs, setJobs] = useState<Job<R>[]>([]);
  const jobsRef = useRef<Job<R>[]>([]);
  const controllers = useRef(new Map<string, AbortController>());
  const [running, setRunning] = useState(false);

  const commit = useCallback((next: Job<R>[]) => {
    jobsRef.current = next;
    setJobs(next);
  }, []);
  const patch = useCallback(
    (id: string, p: Partial<Job<R>>) => commit(jobsRef.current.map((j) => (j.id === id ? { ...j, ...p } : j))),
    [commit],
  );

  useEffect(() => {
    const map = controllers.current;
    return () => map.forEach((c) => c.abort());
  }, []);

  const add = useCallback(
    (files: File[]) =>
      commit([
        ...jobsRef.current,
        ...files.map((file): Job<R> => ({ id: `job-${++jobCounter}`, file, status: "queued", progress: 0 })),
      ]),
    [commit],
  );

  const cancel = useCallback(
    (id: string) => {
      const c = controllers.current.get(id);
      if (c) c.abort();
      else patch(id, { status: "cancelled" });
    },
    [patch],
  );

  const remove = useCallback(
    (id: string) => {
      controllers.current.get(id)?.abort();
      commit(jobsRef.current.filter((j) => j.id !== id));
    },
    [commit],
  );

  const clear = useCallback(() => {
    controllers.current.forEach((c) => c.abort());
    commit([]);
  }, [commit]);

  /** Run every queued job, one after another. */
  const start = useCallback(async () => {
    setRunning(true);
    const ids = jobsRef.current.filter((j) => j.status === "queued").map((j) => j.id);
    for (const id of ids) {
      const job = jobsRef.current.find((j) => j.id === id);
      if (!job || job.status !== "queued") continue;
      const controller = new AbortController();
      controllers.current.set(id, controller);
      patch(id, { status: "uploading", progress: 0, error: undefined });
      try {
        const out = await uploadForm<R>(endpoint, buildForm(job.file), {
          signal: controller.signal,
          onProgress: (f) => patch(id, { progress: f }),
          onUploaded: () => patch(id, { status: "processing", progress: 1 }),
        });
        patch(id, { status: "done", progress: 1, result: out.result, blob: out.blob, filename: out.filename });
      } catch (error) {
        if (error instanceof DOMException && error.name === "AbortError") patch(id, { status: "cancelled" });
        else patch(id, { status: "error", error });
      } finally {
        controllers.current.delete(id);
      }
    }
    setRunning(false);
  }, [endpoint, buildForm, patch]);

  return { jobs, add, cancel, remove, clear, start, running, queued: jobs.filter((j) => j.status === "queued").length };
}

/* ---------------------------------------------------------------- */

function StatusFor({ job, verb }: { job: Job<unknown>; verb: string }) {
  switch (job.status) {
    case "queued":
      return <StatusPill tone="neutral">Queued</StatusPill>;
    case "uploading":
      return <StatusPill tone="primary">Uploading {Math.round(job.progress * 100)}%</StatusPill>;
    case "processing":
      return <StatusPill tone="pending">{verb}</StatusPill>;
    case "done":
      return <StatusPill tone="success">Done</StatusPill>;
    case "cancelled":
      return <StatusPill tone="neutral">Cancelled</StatusPill>;
    default:
      return <StatusPill tone="danger">Failed</StatusPill>;
  }
}

function SizeCompare({ original, packaged }: { original: number; packaged: number }) {
  const reduce = useReduced();
  const max = Math.max(original, packaged, 1);
  const rows = [
    { label: "Original", bytes: original, className: "bg-chart-6" },
    { label: "Package", bytes: packaged, className: "bg-chart-1" },
  ];
  return (
    <div className="space-y-2" role="group" aria-label="Size comparison">
      {rows.map((r, i) => (
        <div key={r.label} className="grid grid-cols-[4.5rem_minmax(0,1fr)_auto] items-center gap-3 text-sm">
          <span className="text-muted-foreground">{r.label}</span>
          <div className="h-3 overflow-hidden rounded-full bg-muted">
            <motion.div
              className={cn("h-full rounded-full", r.className)}
              initial={reduce ? false : { width: 0 }}
              animate={{ width: `${Math.max((r.bytes / max) * 100, 1.5)}%` }}
              transition={{ duration: 0.5, ease: EASE, delay: reduce ? 0 : 0.08 * i }}
            />
          </div>
          <span className="font-mono text-xs tabular">{formatBytes(r.bytes)}</span>
        </div>
      ))}
      <p className="text-sm text-muted-foreground">
        {packaged >= original
          ? `The package is ${formatBytes(packaged - original)} larger: header, KEM ciphertext, nonce and tag.`
          : "The package is smaller than the original."}
      </p>
    </div>
  );
}

interface JobRowProps {
  job: Job<FileEncryptResult | FileDecryptResult>;
  kind: "encrypt" | "decrypt";
  onCancel: (id: string) => void;
  onRemove: (id: string) => void;
}

/** One file in the queue: progress, cancel, and a result with a download. */
export function JobRow({ job, kind, onCancel, onRemove }: JobRowProps) {
  const reduce = useReduced();
  const active = job.status === "queued" || job.status === "uploading" || job.status === "processing";
  const r = job.result;
  const enc = kind === "encrypt" ? (r as FileEncryptResult | undefined) : undefined;
  const dec = kind === "decrypt" ? (r as FileDecryptResult | undefined) : undefined;
  const downloadName =
    kind === "encrypt" ? (job.filename ?? `${job.file.name}.lzero`) : (dec?.original_name ?? job.filename ?? `${job.file.name}.decrypted`);

  return (
    <motion.li
      layout={!reduce}
      initial={reduce ? false : { opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.22, ease: EASE }}
      className="rounded-2xl border border-border/60 bg-surface-2 p-3.5"
    >
      <div className="flex items-start gap-3">
        <FileIcon className="mt-0.5 size-5 shrink-0 text-muted-foreground" aria-hidden />
        <div className="min-w-0 flex-1">
          <p className="truncate text-sm font-medium">{job.file.name}</p>
          <p className="font-mono text-xs text-muted-foreground tabular">{formatBytes(job.file.size)}</p>
        </div>
        <StatusFor job={job} verb={kind === "encrypt" ? "Encrypting" : "Decrypting"} />
        {active ? (
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="min-h-11 sm:min-h-9"
            onClick={() => onCancel(job.id)}
            aria-label={`Cancel ${job.file.name}`}
          >
            Cancel
          </Button>
        ) : (
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            className="size-11 sm:size-9"
            onClick={() => onRemove(job.id)}
            aria-label={`Remove ${job.file.name}`}
          >
            <X className="size-4" />
          </Button>
        )}
      </div>

      {job.status === "uploading" || job.status === "processing" ? (
        <div className="mt-3">
          {job.status === "uploading" ? (
            <Progress value={Math.round(job.progress * 100)} aria-label={`Upload progress for ${job.file.name}`} className="h-1.5" />
          ) : (
            <div
              role="progressbar"
              aria-label={`${kind === "encrypt" ? "Encrypting" : "Decrypting"} ${job.file.name}`}
              className="relative h-1.5 overflow-hidden rounded-full bg-muted"
            >
              <motion.span
                className="absolute inset-y-0 w-1/3 rounded-full bg-primary"
                animate={reduce ? { x: "100%" } : { x: ["-100%", "300%"] }}
                transition={reduce ? { duration: 0 } : { duration: 1.1, ease: "easeInOut", repeat: Infinity }}
              />
            </div>
          )}
        </div>
      ) : null}

      {job.status === "error" ? <ErrorNote error={job.error} className="mt-3" /> : null}

      {job.status === "done" && r ? (
        <div className="mt-4 space-y-4" aria-live="polite">
          {enc ? <SizeCompare original={enc.original_size} packaged={enc.package_size} /> : null}
          <div className="flex flex-wrap items-center gap-2">
            {dec ? (
              <StatusPill tone="success" icon={ShieldCheck}>
                Integrity verified
              </StatusPill>
            ) : null}
            <TimingBadge ms={r.timing_ms.total} label="total" />
            {dec ? <SizeBadge bytes={dec.original_size} label="original" /> : null}
          </div>
          <div className="flex min-w-0 items-center gap-1">
            <span className="shrink-0 text-xs text-muted-foreground">SHA-256 of the original</span>
            <code className="min-w-0 flex-1 truncate font-mono text-xs" title={r.sha256}>
              {r.sha256}
            </code>
            <CopyButton value={r.sha256} aria-label="Copy SHA-256" />
          </div>
          {job.blob ? (
            <DownloadButton
              variant="default"
              size="lg"
              className="min-h-11"
              label={`Download ${downloadName}`}
              filename={downloadName}
              data={job.blob}
            />
          ) : null}
        </div>
      ) : null}
    </motion.li>
  );
}
