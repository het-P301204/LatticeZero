"use client";

import { useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { ChartFrame, useReduced } from "@/components/lz";
import { formatBytes } from "@/lib/format";
import type { AlgorithmParameterSet } from "@/lib/api/types";
import { AXIS_LINE, AXIS_TICK, GRID_STROKE, LogToggle, TOOLTIP_PROPS, compactNumber, logAxis, orderSpan } from "./chart-kit";

type SizeKey = "public_key" | "private_key" | "ciphertext" | "signature" | "shared_secret";

const SERIES: { key: SizeKey; label: string; color: string }[] = [
  { key: "public_key", label: "Public key", color: "var(--chart-1)" },
  { key: "private_key", label: "Private key", color: "var(--chart-2)" },
  { key: "ciphertext", label: "Ciphertext", color: "var(--chart-3)" },
  { key: "signature", label: "Signature", color: "var(--chart-4)" },
  { key: "shared_secret", label: "Shared secret", color: "var(--chart-6)" },
];

/** Reference sizes (bytes) of the parameter sets, as published in the standard and returned by the API. */
export function SizeChart({ sets, algorithmName }: { sets: AlgorithmParameterSet[]; algorithmName: string }) {
  const reduce = useReduced();
  const present = SERIES.filter((s) => sets.some((p) => typeof p[s.key] === "number"));
  const all = sets.flatMap((p) => present.map((s) => p[s.key]).filter((v): v is number => typeof v === "number"));
  const span = orderSpan(all);
  const [log, setLog] = useState<boolean | null>(null);
  const useLog = log ?? span >= 2;
  const axis = useLog ? logAxis(all) : null;

  if (present.length === 0 || sets.length === 0) return null;

  const data = sets.map((p) => ({ name: p.name, ...Object.fromEntries(present.map((s) => [s.key, p[s.key] ?? null])) }));

  return (
    <ChartFrame
      title={`${algorithmName} reference sizes`}
      description="Sizes in bytes for each parameter set, as listed in the standard. These are reference values, not measurements."
      legend={present.map((s) => ({ label: s.label, color: s.color }))}
      height={Math.max(240, 60 + sets.length * 18)}
      actions={
        <LogToggle
          checked={useLog}
          onCheckedChange={setLog}
          hint={span >= 2 ? `Values span ${span.toFixed(1)} orders of magnitude` : undefined}
        />
      }
      table={{
        columns: ["Parameter set", ...present.map((s) => `${s.label} (B)`)],
        rows: sets.map((p) => [p.name, ...present.map((s) => (typeof p[s.key] === "number" ? formatBytes(p[s.key] as number) : null))]),
        caption: "Reference sizes from the standard, in bytes.",
      }}
    >
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: 0 }} barGap={2} barCategoryGap="22%">
          <CartesianGrid vertical={false} stroke={GRID_STROKE} strokeDasharray="3 4" />
          <XAxis dataKey="name" tick={AXIS_TICK} axisLine={AXIS_LINE} tickLine={false} interval={0} />
          <YAxis
            tick={AXIS_TICK}
            axisLine={false}
            tickLine={false}
            width={48}
            tickFormatter={compactNumber}
            {...(axis ? { scale: "log" as const, domain: axis.domain, ticks: axis.ticks, allowDataOverflow: true } : {})}
          />
          <Tooltip {...TOOLTIP_PROPS} formatter={(v) => (typeof v === "number" ? formatBytes(v) : String(v))} />
          {present.map((s) => (
            <Bar
              key={s.key}
              dataKey={s.key}
              name={s.label}
              fill={s.color}
              radius={[4, 4, 0, 0]}
              maxBarSize={28}
              isAnimationActive={!reduce}
              animationDuration={600}
              animationEasing="ease-out"
            />
          ))}
        </BarChart>
      </ResponsiveContainer>
    </ChartFrame>
  );
}
