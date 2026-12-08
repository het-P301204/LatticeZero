"use client";

import { BarChart3 } from "lucide-react";
import { useId, useState } from "react";
import { Bar, BarChart, CartesianGrid, Cell, LabelList, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { ChartFrame } from "@/components/lz/ChartFrame";
import { ExplainPanel } from "@/components/lz/ExplainPanel";
import { Reveal, useReduced } from "@/components/lz/motion";
import { api } from "@/lib/api/client";
import type { SignatureAlgorithm, SignatureCompareResponse } from "@/lib/api/types";
import { formatBytes, formatInt, formatMs } from "@/lib/format";
import { ErrorNote } from "./errors";
import { DEFAULT_COMPARE, SIGNATURE_OPTIONS, isPqc } from "./signatureOptions";
import { RunButton, StepPanel, useRunner } from "./ui";

const MAX_ALGS = 8;
const PQC_COLOR = "var(--chart-1)";
const CLASSICAL_COLOR = "var(--chart-6)";

interface Datum {
  algorithm: string;
  value: number;
  pqc: boolean;
}

function MetricChart({
  title,
  description,
  data,
  log,
  format,
  unit,
}: {
  title: string;
  description: string;
  data: Datum[];
  log: boolean;
  format: (n: number) => string;
  unit: string;
}) {
  const reduce = useReduced();
  const positives = data.map((d) => d.value).filter((v) => v > 0);
  const lo = positives.length ? 10 ** Math.floor(Math.log10(Math.min(...positives))) : 1;
  return (
    <ChartFrame
      title={title}
      description={description}
      height={Math.max(220, data.length * 36 + 48)}
      legend={[
        { label: "Post-quantum", color: PQC_COLOR },
        { label: "Classical", color: CLASSICAL_COLOR },
      ]}
      table={{
        columns: ["Algorithm", `${title} (${unit})`, "Family"],
        rows: data.map((d) => [d.algorithm, format(d.value), d.pqc ? "Post-quantum" : "Classical"]),
        caption: log ? "The chart uses a logarithmic axis; this table shows the measured values." : undefined,
      }}
    >
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical" margin={{ top: 4, right: 72, bottom: 4, left: 4 }}>
          <CartesianGrid horizontal={false} stroke="var(--border)" />
          <XAxis
            type="number"
            scale={log ? "log" : "linear"}
            domain={log ? [lo, "auto"] : [0, "auto"]}
            allowDataOverflow
            tickFormatter={(v: number) => (unit === "ms" ? String(v) : formatInt(v))}
            tick={{ fontSize: 12, fill: "var(--muted-foreground)" }}
            stroke="var(--border)"
          />
          <YAxis
            type="category"
            dataKey="algorithm"
            width={132}
            tick={{ fontSize: 12, fill: "var(--muted-foreground)" }}
            stroke="var(--border)"
          />
          <Tooltip
            cursor={{ fill: "var(--muted)", opacity: 0.4 }}
            formatter={(v) => [format(Number(v)), title]}
            contentStyle={{
              background: "var(--surface)",
              border: "1px solid var(--border)",
              borderRadius: 12,
              color: "var(--foreground)",
            }}
          />
          <Bar dataKey="value" radius={[0, 8, 8, 0]} isAnimationActive={!reduce} animationDuration={600}>
            {data.map((d) => (
              <Cell key={d.algorithm} fill={d.pqc ? PQC_COLOR : CLASSICAL_COLOR} />
            ))}
            <LabelList
              dataKey="value"
              position="right"
              formatter={(v) => format(Number(v))}
              style={{ fontSize: 11, fill: "var(--foreground)" }}
            />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </ChartFrame>
  );
}

/** Real keygen, sign and verify for each chosen algorithm, charted. */
export function CompareCharts() {
  const [selected, setSelected] = useState<SignatureAlgorithm[]>(DEFAULT_COMPARE);
  const [log, setLog] = useState(true);
  const run = useRunner<SignatureCompareResponse>();
  const logId = useId();

  const toggle = (a: SignatureAlgorithm, on: boolean) =>
    setSelected((cur) => (on ? (cur.length < MAX_ALGS ? [...cur, a] : cur) : cur.filter((x) => x !== a)));

  const res = run.data;
  const series = (pick: (r: SignatureCompareResponse["results"][number]) => number): Datum[] =>
    (res?.results ?? []).map((r) => ({ algorithm: r.algorithm, value: pick(r), pqc: isPqc(r.algorithm) }));

  return (
    <div className="space-y-6">
      <StepPanel
        icon={BarChart3}
        title="Compare signature schemes"
        description={`Each algorithm runs one real key generation, signature and verification. Pick up to ${MAX_ALGS}.`}
      >
        <fieldset className="space-y-3">
          <legend className="sr-only">Algorithms to compare</legend>
          <div className="grid grid-cols-1 gap-x-6 gap-y-1 sm:grid-cols-2 lg:grid-cols-3">
            {SIGNATURE_OPTIONS.map((o) => {
              const checked = selected.includes(o.value);
              const id = `cmp-${o.value}`;
              return (
                <div key={o.value} className="flex min-h-11 items-center gap-3">
                  <Checkbox
                    id={id}
                    checked={checked}
                    disabled={!checked && selected.length >= MAX_ALGS}
                    onCheckedChange={(c) => toggle(o.value, c === true)}
                  />
                  <Label htmlFor={id} className="font-mono text-[13px]">
                    {o.value}
                  </Label>
                </div>
              );
            })}
          </div>
          <p className="text-sm text-muted-foreground" aria-live="polite">
            {selected.length} of {MAX_ALGS} selected. SLH-DSA names ending in s are small and slow; f are fast and large.
          </p>
        </fieldset>
        <RunButton
          loading={run.running}
          loadingLabel="Running"
          disabled={selected.length === 0}
          onClick={() => void run.run(() => api.post<SignatureCompareResponse>("/signatures/compare", { algorithms: selected }))}
        >
          <BarChart3 className="size-4" aria-hidden />
          Run comparison
        </RunButton>
        <ErrorNote error={run.error} title="Comparison failed" />
      </StepPanel>

      {res ? (
        <Reveal className="space-y-5">
          <div className="flex min-h-11 items-center gap-3">
            <Switch id={logId} checked={log} onCheckedChange={setLog} />
            <Label htmlFor={logId}>Logarithmic scale (SLH-DSA signatures are far larger than the rest)</Label>
          </div>
          <div className="grid grid-cols-1 gap-5 xl:grid-cols-2" aria-live="polite">
            <MetricChart
              title="Signature size"
              description={`Bytes in one signature over a ${formatBytes(res.message_size)} message.`}
              data={series((r) => r.sizes.signature)}
              log={log}
              format={formatBytes}
              unit="bytes"
            />
            <MetricChart
              title="Public key size"
              description="Bytes a verifier must obtain and trust."
              data={series((r) => r.sizes.public_key)}
              log={log}
              format={formatBytes}
              unit="bytes"
            />
            <MetricChart
              title="Signing time"
              description="One signature, measured in the engine."
              data={series((r) => r.timing_ms.sign)}
              log={log}
              format={formatMs}
              unit="ms"
            />
            <MetricChart
              title="Verification time"
              description="One verification, measured in the engine."
              data={series((r) => r.timing_ms.verify)}
              log={log}
              format={formatMs}
              unit="ms"
            />
          </div>
          <ExplainPanel title="How to read this" defaultOpen>
            <p>
              Each number comes from a single run, so small timing differences are noise. Look at orders of magnitude:
              ML-DSA signatures are a few kilobytes, SLH-DSA-128s is small but slow to sign, SLH-DSA-128f signs faster
              with a larger signature, and classical schemes are tiny but not safe against a large quantum computer. The
              benchmarking page repeats operations for proper statistics.
            </p>
          </ExplainPanel>
        </Reveal>
      ) : null}
    </div>
  );
}
