"use client";

import { AnimatePresence, motion } from "motion/react";
import { History, Play, Square, Timer, TriangleAlert } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { toast } from "sonner";
import { EASE, EmptyState, ErrorState, ExplainPanel, Panel, StatusPill, useReduced } from "@/components/lz";
import { useCapabilities } from "@/lib/api/hooks";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { api, isApiError } from "@/lib/api/client";
import type {
  Benchmark,
  BenchmarkCategory,
  BenchmarkCreateRequest,
  BenchmarkCreateResponse,
  BenchmarkListResponse,
  JobStatus,
} from "@/lib/api/types";
import { formatBytesHuman, formatPercent, formatRelative } from "@/lib/format";
import { cn } from "@/lib/utils";
import { Segmented } from "../Segmented";
import { BenchmarkResults } from "./BenchmarkResults";
import {
  CATEGORY_OPTIONS,
  PAYLOAD_MAX,
  PAYLOAD_MIN,
  PAYLOAD_PRESETS,
  algorithmsFor,
  clamp,
  defaultSelection,
  takesPayload,
} from "./bench-utils";

const POLL_MS = 700;
const ACTIVE: JobStatus[] = ["queued", "running"];

const STATUS_TONE: Record<JobStatus, "success" | "danger" | "warning" | "pending"> = {
  completed: "success",
  failed: "danger",
  cancelled: "warning",
  queued: "pending",
  running: "pending",
};

function IntField({
  id,
  label,
  value,
  min,
  max,
  onChange,
  hint,
}: {
  id: string;
  label: string;
  value: number;
  min: number;
  max: number;
  onChange: (n: number) => void;
  hint: string;
}) {
  const [text, setText] = useState(String(value));
  const [lastValue, setLastValue] = useState(value);
  if (value !== lastValue) {
    setLastValue(value);
    setText(String(value));
  }
  const parsed = Number(text);
  const invalid = text.trim() === "" || !Number.isInteger(parsed) || parsed < min || parsed > max;
  return (
    <div className="space-y-1.5">
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        type="number"
        inputMode="numeric"
        min={min}
        max={max}
        value={text}
        aria-invalid={invalid || undefined}
        aria-describedby={`${id}-hint`}
        className="h-11 font-mono tabular sm:h-10"
        onChange={(e) => {
          setText(e.target.value);
          const n = Number(e.target.value);
          if (e.target.value.trim() !== "" && Number.isInteger(n) && n >= min && n <= max) {
            setLastValue(n);
            onChange(n);
          }
        }}
        onBlur={() => {
          if (invalid) {
            const fixed = clamp(Number.isFinite(parsed) ? Math.round(parsed) : min, min, max);
            setText(String(fixed));
            setLastValue(fixed);
            onChange(fixed);
          }
        }}
      />
      <p id={`${id}-hint`} className={cn("text-sm", invalid ? "text-danger" : "text-muted-foreground")}>
        {invalid ? `Enter a whole number from ${min} to ${max}.` : hint}
      </p>
    </div>
  );
}

function ProgressBar({ value, status }: { value: number; status: JobStatus }) {
  const reduce = useReduced();
  const pct = Math.round(clamp(value, 0, 1) * 100);
  return (
    <div
      role="progressbar"
      aria-label="Benchmark progress"
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={pct}
      aria-valuetext={`${pct}% complete, ${status}`}
      className="relative h-3 w-full overflow-hidden rounded-full bg-surface-2"
    >
      <motion.div
        className="absolute inset-y-0 left-0 rounded-full"
        style={{ background: "var(--gradient-brand)" }}
        initial={false}
        animate={{ width: `${pct}%` }}
        transition={reduce ? { duration: 0 } : { duration: 0.5, ease: EASE }}
      />
      {status === "queued" && !reduce ? (
        <motion.div
          aria-hidden
          className="absolute inset-y-0 w-1/4 rounded-full bg-primary/40"
          animate={{ left: ["-25%", "100%"] }}
          transition={{ duration: 1.4, ease: "easeInOut", repeat: Infinity }}
        />
      ) : null}
    </div>
  );
}

export function BenchmarkWorkbench() {
  const caps = useCapabilities();
  const reduce = useReduced();
  const maxIter = caps.data?.limits.max_bench_iterations ?? 500;

  const [category, setCategory] = useState<BenchmarkCategory>("kem");
  const [selected, setSelected] = useState<string[] | null>(null);
  const [iterations, setIterations] = useState(50);
  const [warmup, setWarmup] = useState(5);
  const [payload, setPayload] = useState(1024);

  const [runId, setRunId] = useState<string | null>(null);
  const [run, setRun] = useState<Benchmark | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<unknown>(null);
  const [pollError, setPollError] = useState<unknown>(null);
  const [past, setPast] = useState<BenchmarkListResponse | null>(null);
  const [pastError, setPastError] = useState<unknown>(null);
  const resultsRef = useRef<HTMLDivElement>(null);

  const choices = useMemo(() => algorithmsFor(category, caps.data?.algorithms), [category, caps.data]);
  const chosen = selected ?? defaultSelection(category, choices);
  const effectiveIterations = Math.min(iterations, maxIter);

  const loadPast = useCallback(() => {
    api
      .get<BenchmarkListResponse>("/benchmarks", { params: { limit: 10 } })
      .then((d) => {
        setPast(d);
        setPastError(null);
      })
      .catch(setPastError);
  }, []);
  useEffect(() => {
    let live = true;
    api
      .get<BenchmarkListResponse>("/benchmarks", { params: { limit: 10 } })
      .then((d) => live && setPast(d))
      .catch((e) => live && setPastError(e));
    return () => {
      live = false;
    };
  }, []);

  /* Poll the active run until it reaches a terminal state. */
  useEffect(() => {
    if (!runId) return;
    let live = true;
    let timer: ReturnType<typeof setTimeout>;
    const ctrl = new AbortController();
    const tick = async () => {
      try {
        const next = await api.get<Benchmark>(`/benchmarks/${runId}`, { signal: ctrl.signal });
        if (!live) return;
        setRun(next);
        setPollError(null);
        if (ACTIVE.includes(next.status)) timer = setTimeout(tick, POLL_MS);
        else {
          loadPast();
          if (next.status === "completed") {
            toast.success("Benchmark finished");
            requestAnimationFrame(() => resultsRef.current?.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" }));
          }
        }
      } catch (e) {
        if (!live || (e instanceof DOMException && e.name === "AbortError")) return;
        setPollError(e);
      }
    };
    void tick();
    return () => {
      live = false;
      clearTimeout(timer);
      ctrl.abort();
    };
  }, [runId, loadPast, reduce]);

  const active = Boolean(run && ACTIVE.includes(run.status)) || submitting;

  function toggleAlgo(id: string, on: boolean) {
    setSelected((cur) => {
      const base = cur ?? defaultSelection(category, choices);
      return on ? [...base, id] : base.filter((x) => x !== id);
    });
  }

  function changeCategory(next: BenchmarkCategory) {
    setCategory(next);
    setSelected(null);
  }

  async function start() {
    setFormError(null);
    setPollError(null);
    setSubmitting(true);
    const body: BenchmarkCreateRequest = {
      category,
      algorithms: chosen,
      iterations: effectiveIterations,
      warmup,
      ...(takesPayload(category) ? { payload_bytes: payload } : {}),
    };
    try {
      const created = await api.post<BenchmarkCreateResponse>("/benchmarks", body);
      setRun(null);
      setRunId(created.id);
    } catch (e) {
      setFormError(e);
    } finally {
      setSubmitting(false);
    }
  }

  async function cancel() {
    if (!runId) return;
    try {
      await api.post(`/benchmarks/${runId}/cancel`);
      toast.message("Cancelling the benchmark");
    } catch (e) {
      toast.error(isApiError(e) ? e.message : "Could not cancel the run.");
    }
  }

  function open(id: string) {
    setRun(null);
    setPollError(null);
    setRunId(id);
  }

  const groups = (["Post-quantum", "Classical"] as const)
    .map((g) => ({ name: g, items: choices.filter((c) => c.group === g) }))
    .filter((g) => g.items.length > 0);
  const slowSelected = chosen.some((id) => choices.find((c) => c.id === id)?.slow);
  const canStart = chosen.length > 0 && !active && !caps.offline;
  const cat = CATEGORY_OPTIONS.find((c) => c.id === category)!;

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-[minmax(0,1fr)_22rem]">
        <Panel title="Configure a run" description="Pick what to measure, then start. Operations run in the LatticeZero engine on this machine.">
          <form
            className="space-y-6"
            onSubmit={(e) => {
              e.preventDefault();
              if (canStart) void start();
            }}
          >
            <div className="space-y-2">
              <p className="text-sm font-medium" id="bench-category-label">
                Category
              </p>
              <Segmented
                label="Benchmark category"
                value={category}
                onValueChange={changeCategory}
                options={CATEGORY_OPTIONS.map((c) => ({ value: c.id, label: c.label }))}
              />
              <p className="text-sm text-muted-foreground">{cat.description}</p>
            </div>

            <fieldset className="space-y-3">
              <legend className="text-sm font-medium">
                {category === "tls" ? "Client profiles" : "Algorithms"}{" "}
                <span className="font-normal text-muted-foreground">({chosen.length} selected)</span>
              </legend>
              {caps.loading && category !== "tls" ? (
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2" aria-hidden>
                  {Array.from({ length: 4 }, (_, i) => (
                    <Skeleton key={i} className="h-12 rounded-xl" />
                  ))}
                </div>
              ) : caps.offline && category !== "tls" ? (
                <ErrorState title="Could not read engine capabilities" error={caps.error} onRetry={() => void caps.refresh()} />
              ) : choices.length === 0 ? (
                <p className="text-sm text-muted-foreground">The engine reports no algorithms for this category.</p>
              ) : (
                groups.map((g) => (
                  <div key={g.name} className="space-y-2">
                    {groups.length > 1 ? <p className="text-sm text-muted-foreground">{g.name}</p> : null}
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                      {g.items.map((c) => {
                        const checked = chosen.includes(c.id);
                        const id = `algo-${c.id}`;
                        return (
                          <div
                            key={c.id}
                            className={cn(
                              "relative flex min-h-12 items-center gap-3 rounded-xl border px-3 py-2 transition-colors",
                              checked ? "border-primary/50 bg-primary/8" : "bg-surface-2/50",
                              !c.available && "opacity-60",
                            )}
                          >
                            <Checkbox
                              id={id}
                              checked={checked}
                              disabled={!c.available}
                              onCheckedChange={(v) => toggleAlgo(c.id, v === true)}
                            />
                            <Label htmlFor={id} className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-1 leading-snug after:absolute after:inset-0">
                              <span className="font-mono text-[13px] break-all">{c.id}</span>
                              {c.slow ? (
                                <StatusPill tone="warning" icon={Timer}>
                                  Slow
                                </StatusPill>
                              ) : null}
                              {!c.available ? <span className="text-xs font-normal text-muted-foreground">Not available in this engine</span> : null}
                            </Label>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                ))
              )}
              {slowSelected ? (
                <p className="flex items-start gap-2 text-sm text-warning">
                  <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden />
                  SLH-DSA variants ending in s trade speed for small signatures. Signing is much slower, so the engine may cap their iterations.
                </p>
              ) : null}
            </fieldset>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <IntField
                id="bench-iterations"
                label="Iterations"
                value={effectiveIterations}
                min={1}
                max={maxIter}
                onChange={setIterations}
                hint={`Timed repetitions, 1 to ${maxIter}.`}
              />
              <IntField id="bench-warmup" label="Warm-up" value={warmup} min={0} max={50} onChange={setWarmup} hint="Untimed repetitions first, 0 to 50." />
            </div>

            {takesPayload(category) ? (
              <div className="space-y-3">
                <div className="space-y-1.5">
                  <p className="text-sm font-medium">Payload size</p>
                  <div className="flex flex-wrap gap-2" role="group" aria-label="Payload size presets">
                    {PAYLOAD_PRESETS.map((p) => (
                      <button
                        key={p.bytes}
                        type="button"
                        aria-pressed={payload === p.bytes}
                        onClick={() => setPayload(p.bytes)}
                        className={cn(
                          "inline-flex min-h-11 items-center rounded-full border px-4 font-mono text-sm transition-colors outline-none focus-visible:ring-3 focus-visible:ring-ring/50 sm:min-h-9",
                          payload === p.bytes ? "border-primary/60 bg-primary/15 text-primary-text" : "bg-surface-2/50 text-muted-foreground hover:text-foreground",
                        )}
                      >
                        {p.label}
                      </button>
                    ))}
                  </div>
                </div>
                <div className="max-w-xs">
                  <IntField
                    id="bench-payload"
                    label="Payload in bytes"
                    value={payload}
                    min={PAYLOAD_MIN}
                    max={PAYLOAD_MAX}
                    onChange={setPayload}
                    hint={`${formatBytesHuman(payload)}. Allowed: 16 B to 16 MiB.`}
                  />
                </div>
              </div>
            ) : null}

            {formError ? <ErrorState title="Could not start the benchmark" error={formError} /> : null}

            <div className="flex flex-wrap items-center gap-3">
              <Button type="submit" size="lg" disabled={!canStart} className="min-h-11 px-5">
                <Play className="size-4" aria-hidden />
                {active ? "Running…" : "Run benchmark"}
              </Button>
              {chosen.length === 0 && !active ? <p className="text-sm text-muted-foreground">Select at least one algorithm.</p> : null}
            </div>
          </form>
        </Panel>

        <div className="space-y-6">
          <PastRuns past={past} error={pastError} activeId={runId} onOpen={open} onRetry={loadPast} />
          <ExplainPanel title="Methodology" defaultOpen>
            <p>
              Each call is timed with <span className="font-mono">time.perf_counter()</span> around the cryptographic operation only. Warm-up
              iterations run first and are discarded.
            </p>
            <p>Only measured operations are reported. Everything runs on one machine, so numbers are not comparable with other hardware.</p>
            <p>Memory used by native OpenSSL code cannot be measured reliably from Python, so it is not shown.</p>
          </ExplainPanel>
        </div>
      </div>

      <div ref={resultsRef} className="scroll-mt-6" aria-live="polite">
        {pollError ? (
          <ErrorState
            title="Lost contact with the benchmark"
            error={pollError}
            onRetry={() => {
              const id = runId;
              setRunId(null);
              setPollError(null);
              if (id) setTimeout(() => setRunId(id), 0);
            }}
          />
        ) : runId && !run ? (
          <Skeleton className="h-40 rounded-[20px]" aria-label="Loading benchmark" />
        ) : run && ACTIVE.includes(run.status) ? (
          <Panel title="Benchmark running" description="Progress is reported by the engine.">
            <div className="space-y-4">
              <ProgressBar value={run.progress} status={run.status} />
              <div className="flex flex-wrap items-center justify-between gap-3">
                <p className="font-mono text-sm tabular">
                  {formatPercent(run.progress, 1)} <span className="font-sans text-muted-foreground">({run.status})</span>
                </p>
                <Button type="button" variant="outline" className="min-h-11 sm:min-h-10" onClick={cancel}>
                  <Square className="size-4" aria-hidden />
                  Cancel run
                </Button>
              </div>
            </div>
          </Panel>
        ) : run && run.status === "failed" ? (
          <ErrorState title="The benchmark failed" message={run.error ?? "The engine did not report a reason."} />
        ) : run && run.status === "cancelled" ? (
          <EmptyState icon={Square} title="Run cancelled">
            Nothing was saved for this run. Adjust the configuration and start again.
          </EmptyState>
        ) : run ? (
          <AnimatePresence mode="wait">
            <motion.div
              key={run.id}
              initial={reduce ? false : { opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.28, ease: EASE }}
            >
              <BenchmarkResults run={run} />
            </motion.div>
          </AnimatePresence>
        ) : null}
      </div>
    </div>
  );
}

function PastRuns({
  past,
  error,
  activeId,
  onOpen,
  onRetry,
}: {
  past: BenchmarkListResponse | null;
  error: unknown;
  activeId: string | null;
  onOpen: (id: string) => void;
  onRetry: () => void;
}) {
  return (
    <Panel title="Past runs" icon={History} description="Reopen an earlier run.">
      {error ? (
        <ErrorState title="Could not load past runs" error={error} onRetry={onRetry} />
      ) : !past ? (
        <div className="space-y-2" aria-hidden>
          <Skeleton className="h-14 rounded-xl" />
          <Skeleton className="h-14 rounded-xl" />
        </div>
      ) : past.items.length === 0 ? (
        <p className="text-sm text-muted-foreground">No runs yet. Your first run appears here.</p>
      ) : (
        <ul className="space-y-2">
          {past.items.map((b) => {
            const label = CATEGORY_OPTIONS.find((c) => c.id === b.category)?.label ?? b.category;
            return (
              <li key={b.id}>
                <button
                  type="button"
                  onClick={() => onOpen(b.id)}
                  aria-current={activeId === b.id ? "true" : undefined}
                  className={cn(
                    "flex min-h-14 w-full flex-col items-start gap-1 rounded-xl border px-3 py-2 text-left transition-colors outline-none hover:bg-surface-2 focus-visible:ring-3 focus-visible:ring-ring/50",
                    activeId === b.id && "border-primary/50 bg-primary/8",
                  )}
                >
                  <span className="flex w-full flex-wrap items-center justify-between gap-2">
                    <span className="text-sm font-medium">{label}</span>
                    <StatusPill tone={STATUS_TONE[b.status]}>{b.status}</StatusPill>
                  </span>
                  <span className="max-w-full truncate font-mono text-xs text-muted-foreground">{b.algorithms.join(", ")}</span>
                  <span className="text-xs text-muted-foreground">
                    {formatRelative(b.created_at)}
                    {b.is_demo ? " · demo data" : ""}
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </Panel>
  );
}
