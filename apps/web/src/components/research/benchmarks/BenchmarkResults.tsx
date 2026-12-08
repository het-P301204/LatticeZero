"use client";

import { motion } from "motion/react";
import { Cpu, FileDown, FileJson, FileSpreadsheet, LoaderCircle } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { toast } from "sonner";
import { Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { ChartFrame, EASE, ExplainPanel, Inset, Panel, StatusPill, useReduced } from "@/components/lz";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, isApiError } from "@/lib/api/client";
import type { Benchmark, BenchmarkResult } from "@/lib/api/types";
import { saveBlob } from "@/lib/download";
import { formatBytes, formatBytesHuman, formatDateTime, formatInt, formatMs } from "@/lib/format";
import { AXIS_LINE, AXIS_TICK, GRID_STROKE, LogToggle, TOOLTIP_PROPS, compactNumber, logAxis, orderSpan } from "../chart-kit";
import { Segmented } from "../Segmented";
import {
  OPERATION_LABEL,
  SIZE_METRIC_LABEL,
  isPqc,
  operationsOf,
  quartiles,
  resultsFor,
  sizeRows,
  type SizeMetric,
} from "./bench-utils";

/** PQC and hybrid use the violet family; classical uses cyan (docs/DESIGN.md section 2). */
const PQC_COLOR = "var(--chart-1)";
const CLASSICAL_COLOR = "var(--chart-2)";
const familyColor = (algorithm: string) => (isPqc(algorithm) ? PQC_COLOR : CLASSICAL_COLOR);
const FAMILY_LEGEND = [
  { label: "Post-quantum or hybrid", color: PQC_COLOR },
  { label: "Classical", color: CLASSICAL_COLOR },
];

/* ------------------------------------------------------------------ */
/* Exports                                                             */
/* ------------------------------------------------------------------ */

function ExportButtons({ id }: { id: string }) {
  const [busy, setBusy] = useState<string | null>(null);

  async function run(key: string, path: string, params: Record<string, string>, fallback: string) {
    setBusy(key);
    try {
      const { blob, filename } = await api.getBlob(path, { params });
      saveBlob(blob, filename ?? fallback);
      toast.success(`Saved ${filename ?? fallback}`);
    } catch (e) {
      toast.error(isApiError(e) ? e.message : "The export did not complete. Try again.");
    } finally {
      setBusy(null);
    }
  }

  const short = id.slice(0, 8);
  const items = [
    { key: "csv", label: "CSV", icon: FileSpreadsheet, path: `/benchmarks/${id}/export`, params: { format: "csv" }, file: `latticezero-benchmark-${short}.csv` },
    { key: "json", label: "JSON", icon: FileJson, path: `/benchmarks/${id}/export`, params: { format: "json" }, file: `latticezero-benchmark-${short}.json` },
    { key: "pdf", label: "PDF report", icon: FileDown, path: `/reports/benchmark/${id}`, params: { format: "pdf" }, file: `latticezero-benchmark-${short}.pdf` },
  ];
  return (
    <div className="flex flex-wrap gap-2" role="group" aria-label="Export results">
      {items.map((it) => {
        const Icon = it.icon;
        return (
          <Button
            key={it.key}
            type="button"
            variant="outline"
            className="min-h-11 sm:min-h-10"
            disabled={busy !== null}
            onClick={() => run(it.key, it.path, it.params, it.file)}
          >
            {busy === it.key ? <LoaderCircle className="size-4 animate-spin" aria-hidden /> : <Icon className="size-4" aria-hidden />}
            Export {it.label}
          </Button>
        );
      })}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Environment                                                         */
/* ------------------------------------------------------------------ */

function EnvironmentCard({ run }: { run: Benchmark }) {
  const env = run.environment;
  const providers = (env?.providers ?? []).map((p) => (typeof p === "string" ? p : `${p.name} ${p.version}`));
  const rows: [string, string][] = [
    ["CPU", env?.cpu ?? "—"],
    ["Logical CPUs", env?.cpu_count !== undefined ? String(env.cpu_count) : "—"],
    ["Operating system", [env?.platform, env?.machine].filter(Boolean).join(", ") || "—"],
    ["Python", env?.python ?? "—"],
  ];
  return (
    <Panel title="Environment" icon={Cpu} description="Where these numbers were measured. Results from other machines are not comparable.">
      <dl className="grid grid-cols-1 gap-x-8 gap-y-3 text-sm sm:grid-cols-2">
        {rows.map(([k, v]) => (
          <div key={k} className="min-w-0">
            <dt className="text-muted-foreground">{k}</dt>
            <dd className="mt-0.5 font-mono break-words tabular">{v}</dd>
          </div>
        ))}
        <div className="sm:col-span-2">
          <dt className="text-muted-foreground">Providers</dt>
          <dd className="mt-1.5 flex flex-wrap gap-2">
            {providers.length ? (
              providers.map((p) => (
                <span key={p} className="rounded-full border bg-surface-2 px-2.5 py-0.5 font-mono text-xs">
                  {p}
                </span>
              ))
            ) : (
              <span className="font-mono">—</span>
            )}
          </dd>
        </div>
      </dl>
    </Panel>
  );
}

/* ------------------------------------------------------------------ */
/* Comparison: mean / median / p95                                     */
/* ------------------------------------------------------------------ */

const STAT_OPACITY = { mean: 1, median: 0.65, p95: 0.35 } as const;

function ComparisonChart({ results, operation }: { results: BenchmarkResult[]; operation: string }) {
  const reduce = useReduced();
  const data = results.map((r) => ({
    name: r.algorithm,
    mean: r.stats.mean,
    median: r.stats.median,
    p95: r.stats.p95,
  }));
  const values = data.flatMap((d) => [d.mean, d.median, d.p95]);
  const span = orderSpan(values);
  const [log, setLog] = useState<boolean | null>(null);
  const useLog = log ?? span >= 2;
  const axis = useLog ? logAxis(values) : null;

  return (
    <ChartFrame
      title={`${operation}: mean, median and p95`}
      description="Time per call in milliseconds. In each group the bars are mean (solid), median (medium) and p95 (light)."
      legend={FAMILY_LEGEND}
      height={Math.max(280, 200 + data.length * 6)}
      actions={<LogToggle checked={useLog} onCheckedChange={setLog} hint={span >= 2 ? `Values span ${span.toFixed(1)} orders of magnitude` : undefined} />}
      table={{
        columns: ["Algorithm", "Mean (ms)", "Median (ms)", "p95 (ms)"],
        rows: data.map((d) => [d.name, formatMs(d.mean), formatMs(d.median), formatMs(d.p95)]),
        caption: `${operation}, measured on this machine.`,
      }}
    >
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: 0 }} barGap={2} barCategoryGap="20%">
          <CartesianGrid vertical={false} stroke={GRID_STROKE} strokeDasharray="3 4" />
          <XAxis dataKey="name" tick={AXIS_TICK} axisLine={AXIS_LINE} tickLine={false} interval={0} angle={data.length > 4 ? -25 : 0} textAnchor={data.length > 4 ? "end" : "middle"} height={data.length > 4 ? 70 : 30} />
          <YAxis
            tick={AXIS_TICK}
            axisLine={false}
            tickLine={false}
            width={52}
            tickFormatter={compactNumber}
            {...(axis ? { scale: "log" as const, domain: axis.domain, ticks: axis.ticks, allowDataOverflow: true } : {})}
          />
          <Tooltip {...TOOLTIP_PROPS} formatter={(v) => (typeof v === "number" ? formatMs(v) : String(v))} />
          {(["mean", "median", "p95"] as const).map((k) => (
            <Bar
              key={k}
              dataKey={k}
              name={k === "p95" ? "p95" : k[0].toUpperCase() + k.slice(1)}
              radius={[4, 4, 0, 0]}
              maxBarSize={26}
              fillOpacity={STAT_OPACITY[k]}
              isAnimationActive={!reduce}
              animationDuration={650}
              animationEasing="ease-out"
            >
              {data.map((d) => (
                <Cell key={d.name} fill={familyColor(d.name)} />
              ))}
            </Bar>
          ))}
        </BarChart>
      </ResponsiveContainer>
    </ChartFrame>
  );
}

/* ------------------------------------------------------------------ */
/* Latency distribution: box plus strip, plain SVG                     */
/* ------------------------------------------------------------------ */

function useElementWidth<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(640);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    setWidth(el.clientWidth || 640);
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(([entry]) => setWidth(Math.round(entry.contentRect.width) || 640));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, width] as const;
}

/** Deterministic vertical jitter so the strip does not reshuffle between renders. */
const jitter = (i: number) => ((Math.sin(i * 12.9898) * 43758.5453) % 1 + 1) % 1;

const ROW_H = 52;
const PAD = { top: 8, right: 16, bottom: 28 };

function DistributionPlot({ results, log }: { results: BenchmarkResult[]; log: boolean }) {
  const reduce = useReduced();
  const [ref, width] = useElementWidth<HTMLDivElement>();
  const compact = width < 480;
  const left = compact ? 84 : 150;
  const plotW = Math.max(120, width - left - PAD.right);

  const mins = results.map((r) => r.stats.min);
  const maxs = results.map((r) => r.stats.max);
  const lax = log ? logAxis([...mins, ...maxs]) : null;
  const lo = lax ? lax.domain[0] : 0;
  const hi = lax ? lax.domain[1] : Math.max(...maxs, 0) * 1.04 || 1;
  const x = (v: number) => {
    const t = lax ? (Math.log10(Math.max(v, lo)) - Math.log10(lo)) / (Math.log10(hi) - Math.log10(lo)) : (v - lo) / (hi - lo);
    return left + Math.min(1, Math.max(0, t)) * plotW;
  };
  const ticks = lax ? lax.ticks : Array.from({ length: 5 }, (_, i) => (hi * i) / 4);
  const height = PAD.top + results.length * ROW_H + PAD.bottom;

  return (
    <div ref={ref} className="w-full overflow-hidden" style={{ height }}>
      <svg width={width} height={height} role="img" aria-label="Latency distribution per algorithm. A data table is available." className="block">
        {ticks.map((t) => (
          <g key={t}>
            <line x1={x(t)} x2={x(t)} y1={PAD.top} y2={height - PAD.bottom} stroke={GRID_STROKE} strokeDasharray="3 4" />
            <text x={x(t)} y={height - 8} textAnchor="middle" fontSize={11} fill="var(--muted-foreground)" style={{ fontFamily: "var(--font-mono)" }}>
              {compactNumber(t)}
            </text>
          </g>
        ))}
        {results.map((r, row) => {
          const cy = PAD.top + row * ROW_H + ROW_H / 2;
          const color = familyColor(r.algorithm);
          const q = quartiles(r.samples);
          const hasBox = r.samples.length >= 2 && Number.isFinite(q.q1);
          const label = compact && r.algorithm.length > 11 ? `${r.algorithm.slice(0, 10)}…` : r.algorithm;
          return (
            <g key={`${r.algorithm}-${r.operation}`}>
              <text x={left - 10} y={cy + 4} textAnchor="end" fontSize={12} fill="var(--foreground)" style={{ fontFamily: "var(--font-mono)" }}>
                <title>{r.algorithm}</title>
                {label}
              </text>
              <line x1={x(r.stats.min)} x2={x(r.stats.max)} y1={cy} y2={cy} stroke={color} strokeOpacity={0.6} strokeWidth={1.5} />
              {r.samples.map((s, i) => (
                <motion.circle
                  key={i}
                  cx={x(s)}
                  cy={cy + (jitter(i) - 0.5) * (ROW_H - 18)}
                  r={1.8}
                  fill={color}
                  initial={reduce ? false : { opacity: 0 }}
                  animate={{ opacity: 0.4 }}
                  transition={{ duration: 0.4, delay: reduce ? 0 : 0.2 + row * 0.05, ease: EASE }}
                />
              ))}
              {hasBox ? (
                <motion.rect
                  x={x(q.q1)}
                  y={cy - 9}
                  height={18}
                  rx={6}
                  fill={color}
                  fillOpacity={0.28}
                  stroke={color}
                  strokeWidth={1.5}
                  initial={reduce ? false : { width: 0 }}
                  animate={{ width: Math.max(2, x(q.q3) - x(q.q1)) }}
                  transition={{ duration: 0.5, delay: reduce ? 0 : row * 0.05, ease: EASE }}
                />
              ) : null}
              {hasBox ? <line x1={x(q.median)} x2={x(q.median)} y1={cy - 9} y2={cy + 9} stroke="var(--foreground)" strokeWidth={2} strokeLinecap="round" /> : null}
              <rect
                x={x(r.stats.mean) - 4}
                y={cy - 4}
                width={8}
                height={8}
                transform={`rotate(45 ${x(r.stats.mean)} ${cy})`}
                fill="var(--surface)"
                stroke="var(--foreground)"
                strokeWidth={1.5}
              />
              <line x1={x(r.stats.p95)} x2={x(r.stats.p95)} y1={cy - 13} y2={cy + 13} stroke="var(--chart-4)" strokeWidth={2} strokeLinecap="round" />
            </g>
          );
        })}
      </svg>
    </div>
  );
}

function DistributionChart({ results, operation }: { results: BenchmarkResult[]; operation: string }) {
  const mins = results.map((r) => r.stats.min);
  const maxs = results.map((r) => r.stats.max);
  const span = orderSpan([...mins, ...maxs]);
  const [log, setLog] = useState<boolean | null>(null);
  const useLog = log ?? span >= 2;
  const rows = results.map((r) => {
    const q = quartiles(r.samples);
    return [r.algorithm, formatMs(r.stats.min), formatMs(q.q1), formatMs(r.stats.median), formatMs(q.q3), formatMs(r.stats.p95), formatMs(r.stats.max), formatInt(r.samples.length)];
  });
  return (
    <ChartFrame
      title={`${operation}: latency distribution`}
      description="Every returned sample as a dot, in milliseconds. Box: 25th to 75th percentile with the median as a line. Diamond: mean. Amber tick: p95. Thin line: minimum to maximum."
      legend={FAMILY_LEGEND}
      height={8 + results.length * ROW_H + 28}
      actions={<LogToggle checked={useLog} onCheckedChange={setLog} hint={span >= 2 ? `Values span ${span.toFixed(1)} orders of magnitude` : undefined} />}
      table={{
        columns: ["Algorithm", "Min", "25th pct", "Median", "75th pct", "p95", "Max", "Samples"],
        rows,
        caption: "Quartiles are computed in the browser from the returned samples; min, median, p95 and max come from the engine.",
      }}
    >
      <DistributionPlot results={results} log={useLog} />
    </ChartFrame>
  );
}

/* ------------------------------------------------------------------ */
/* Sizes: measured vs FIPS reference                                   */
/* ------------------------------------------------------------------ */

function SizeComparison({ run }: { run: Benchmark }) {
  const reduce = useReduced();
  const [metric, setMetric] = useState<SizeMetric>("public_key");
  const rows = useMemo(() => sizeRows(run.sizes ?? [], run.reference_sizes ?? [], metric), [run, metric]);
  const values = rows.flatMap((r) => [r.measured, r.reference]).filter((v): v is number => v !== null);
  const span = orderSpan(values);
  const [log, setLog] = useState<boolean | null>(null);
  const useLog = log ?? span >= 2;
  const axis = useLog ? logAxis(values) : null;
  const refSource = run.reference_sizes?.[0]?.source;

  if (!(run.sizes?.length || run.reference_sizes?.length)) return null;

  const hasRef = rows.some((r) => r.reference !== null);
  const data = rows.map((r) => ({ name: r.algorithm, measured: r.measured, reference: r.reference }));

  return (
    <ChartFrame
      title="Key, ciphertext and signature sizes"
      description={`Bytes. "Measured" is the length of the bytes this run produced. "FIPS reference" is the published size${refSource ? ` (${refSource})` : ""}, where one exists.`}
      legend={[...FAMILY_LEGEND, { label: "Measured: solid. FIPS reference: outlined", color: "var(--muted-foreground)" }]}
      height={Math.max(280, 200 + data.length * 6)}
      actions={
        <>
          <Segmented
            label="Size to compare"
            value={metric}
            onValueChange={setMetric}
            options={(Object.keys(SIZE_METRIC_LABEL) as SizeMetric[]).map((m) => ({ value: m, label: SIZE_METRIC_LABEL[m] }))}
          />
          <LogToggle checked={useLog} onCheckedChange={setLog} hint={span >= 2 ? `Values span ${span.toFixed(1)} orders of magnitude` : undefined} />
        </>
      }
      table={{
        columns: ["Algorithm", "Measured", "FIPS reference"],
        rows: rows.map((r) => [r.algorithm, r.measured === null ? null : formatBytes(r.measured), r.reference === null ? null : formatBytes(r.reference)]),
        caption: `${SIZE_METRIC_LABEL[metric]}. A dash means no value was returned.`,
      }}
    >
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: 0 }} barGap={2} barCategoryGap="22%">
          <CartesianGrid vertical={false} stroke={GRID_STROKE} strokeDasharray="3 4" />
          <XAxis dataKey="name" tick={AXIS_TICK} axisLine={AXIS_LINE} tickLine={false} interval={0} angle={data.length > 4 ? -25 : 0} textAnchor={data.length > 4 ? "end" : "middle"} height={data.length > 4 ? 70 : 30} />
          <YAxis
            tick={AXIS_TICK}
            axisLine={false}
            tickLine={false}
            width={52}
            tickFormatter={compactNumber}
            {...(axis ? { scale: "log" as const, domain: axis.domain, ticks: axis.ticks, allowDataOverflow: true } : {})}
          />
          <Tooltip {...TOOLTIP_PROPS} formatter={(v) => (typeof v === "number" ? formatBytes(v) : String(v))} />
          <Bar dataKey="measured" name="Measured" radius={[4, 4, 0, 0]} maxBarSize={30} isAnimationActive={!reduce} animationDuration={650} animationEasing="ease-out">
            {data.map((d) => (
              <Cell key={d.name} fill={familyColor(d.name)} />
            ))}
          </Bar>
          {hasRef ? (
            <Bar dataKey="reference" name="FIPS reference" radius={[4, 4, 0, 0]} maxBarSize={30} isAnimationActive={!reduce} animationDuration={650} animationEasing="ease-out">
              {data.map((d) => (
                <Cell key={d.name} fill={familyColor(d.name)} fillOpacity={0.12} stroke={familyColor(d.name)} strokeWidth={1.5} strokeDasharray="4 3" />
              ))}
            </Bar>
          ) : null}
        </BarChart>
      </ResponsiveContainer>
    </ChartFrame>
  );
}

/* ------------------------------------------------------------------ */
/* Throughput                                                          */
/* ------------------------------------------------------------------ */

function ThroughputChart({ run }: { run: Benchmark }) {
  const reduce = useReduced();
  const withTp = run.results.filter((r) => r.throughput_mib_s !== null && r.throughput_mib_s !== undefined);
  const ops = operationsOf(withTp);
  const algos = Array.from(new Set(withTp.map((r) => r.algorithm)));
  const data = algos.map((a) => ({
    name: a,
    ...Object.fromEntries(ops.map((op) => [op, withTp.find((r) => r.algorithm === a && r.operation === op)?.throughput_mib_s ?? null])),
  }));
  const colors = ["var(--chart-2)", "var(--chart-6)", "var(--chart-3)"];
  const payload = run.config?.payload_bytes;
  if (withTp.length === 0) return null;

  return (
    <ChartFrame
      title="Throughput"
      description={`MiB per second${payload ? ` with a ${formatBytesHuman(payload)} payload` : ""}, as returned by the engine. Higher is faster.`}
      legend={ops.map((op, i) => ({ label: OPERATION_LABEL[op], color: colors[i % colors.length] }))}
      height={260}
      table={{
        columns: ["Algorithm", ...ops.map((op) => `${OPERATION_LABEL[op]} (MiB/s)`)],
        rows: data.map((d) => [d.name, ...ops.map((op) => ((d as Record<string, unknown>)[op] as number | null))]),
      }}
    >
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: 0 }} barGap={2} barCategoryGap="24%">
          <CartesianGrid vertical={false} stroke={GRID_STROKE} strokeDasharray="3 4" />
          <XAxis dataKey="name" tick={AXIS_TICK} axisLine={AXIS_LINE} tickLine={false} interval={0} />
          <YAxis tick={AXIS_TICK} axisLine={false} tickLine={false} width={52} tickFormatter={compactNumber} />
          <Tooltip {...TOOLTIP_PROPS} formatter={(v) => (typeof v === "number" ? `${+v.toPrecision(4)} MiB/s` : String(v))} />
          {ops.map((op, i) => (
            <Bar key={op} dataKey={op} name={OPERATION_LABEL[op]} fill={colors[i % colors.length]} radius={[4, 4, 0, 0]} maxBarSize={36} isAnimationActive={!reduce} animationDuration={650} animationEasing="ease-out" />
          ))}
        </BarChart>
      </ResponsiveContainer>
    </ChartFrame>
  );
}

/* ------------------------------------------------------------------ */
/* Stats table                                                         */
/* ------------------------------------------------------------------ */

function StatsTable({ results }: { results: BenchmarkResult[] }) {
  const cols = ["min", "max", "mean", "median", "stdev", "p95"] as const;
  return (
    <Panel title="All statistics" description="Milliseconds per call unless noted. n is the number of timed iterations." padding="md">
      <div className="scrollbar-thin overflow-x-auto rounded-2xl border">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead scope="col">Algorithm</TableHead>
              <TableHead scope="col">Operation</TableHead>
              <TableHead scope="col">Provider</TableHead>
              <TableHead scope="col" className="text-right">n</TableHead>
              {cols.map((c) => (
                <TableHead key={c} scope="col" className="text-right whitespace-nowrap">
                  {c === "p95" ? "p95" : c[0].toUpperCase() + c.slice(1)} (ms)
                </TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {results.map((r) => (
              <TableRow key={`${r.algorithm}-${r.operation}`}>
                <TableHead scope="row" className="font-mono font-medium whitespace-nowrap text-foreground">
                  {r.algorithm}
                </TableHead>
                <TableCell>{OPERATION_LABEL[r.operation] ?? r.operation}</TableCell>
                <TableCell className="font-mono text-xs text-muted-foreground">{r.provider}</TableCell>
                <TableCell className="text-right font-mono tabular">{formatInt(r.stats.n)}</TableCell>
                {cols.map((c) => (
                  <TableCell key={c} className="text-right font-mono tabular whitespace-nowrap">
                    {formatMs(r.stats[c]).replace(" ms", "")}
                  </TableCell>
                ))}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    </Panel>
  );
}

/* ------------------------------------------------------------------ */
/* Composite                                                           */
/* ------------------------------------------------------------------ */

export function BenchmarkResults({ run }: { run: Benchmark }) {
  const ops = useMemo(() => operationsOf(run.results), [run.results]);
  const [picked, setPicked] = useState<string | null>(null);
  const op = (picked && ops.includes(picked as never) ? picked : ops[0]) as (typeof ops)[number] | undefined;
  const subset = op ? resultsFor(run.results, op) : [];
  const opLabel = op ? OPERATION_LABEL[op] : "";

  if (run.results.length === 0) {
    return (
      <Panel title="No results">
        <p className="text-sm text-muted-foreground">The run finished without returning any measurements.</p>
      </Panel>
    );
  }

  return (
    <div className="space-y-6" data-testid="benchmark-results">
      <Panel
        title="Results"
        description={`Finished ${formatDateTime(run.finished_at ?? run.created_at)}.`}
        actions={
          <>
            {run.is_demo ? <StatusPill tone="warning">Demo data</StatusPill> : null}
            <ExportButtons id={run.id} />
          </>
        }
      >
        <div className="flex flex-wrap items-center gap-3">
          <span className="text-sm text-muted-foreground">Operation</span>
          <Segmented
            label="Operation shown in the comparison and distribution charts"
            value={(op ?? ops[0]) as string}
            onValueChange={setPicked}
            options={ops.map((o) => ({ value: o as string, label: OPERATION_LABEL[o] ?? o }))}
          />
        </div>
      </Panel>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <ComparisonChart results={subset} operation={opLabel} />
        <DistributionChart results={subset} operation={opLabel} />
      </div>
      <SizeComparison run={run} />
      <ThroughputChart run={run} />
      <StatsTable results={run.results} />
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <EnvironmentCard run={run} />
        <Panel title="Notes">
          {run.notes?.length ? (
            <ul className="list-disc space-y-1.5 pl-5 text-sm marker:text-muted-foreground">
              {run.notes.map((n) => (
                <li key={n}>{n}</li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-muted-foreground">The engine returned no notes for this run.</p>
          )}
          <Inset className="mt-4 text-sm text-muted-foreground">
            Every number on this page was returned by the engine for this run. Nothing is estimated or smoothed in the browser, except the quartiles in the distribution table, which are computed from the returned samples.
          </Inset>
        </Panel>
      </div>
      <ExplainPanel title="How to read these numbers">
        <p>
          Each iteration times only the cryptographic operation with <span className="font-mono">time.perf_counter()</span>. Key generation
          for signing, encoding and network I/O are outside the timer unless the operation is named for them.
        </p>
        <p>Warm-up iterations run first and are discarded. Results come from one machine, so compare algorithms within a run rather than across runs.</p>
      </ExplainPanel>
    </div>
  );
}
