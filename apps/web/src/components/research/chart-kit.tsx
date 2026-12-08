"use client";

import { useId } from "react";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";

/** Shared Recharts props. Colours come from the chart tokens in globals.css (docs/DESIGN.md section 2). */
export const AXIS_TICK = { fill: "var(--muted-foreground)", fontSize: 12 } as const;
export const AXIS_LINE = { stroke: "var(--border)" } as const;
export const GRID_STROKE = "var(--border)";

export const TOOLTIP_PROPS = {
  cursor: { fill: "var(--muted)", opacity: 0.5 },
  contentStyle: {
    background: "var(--surface)",
    border: "1px solid var(--border)",
    borderRadius: 14,
    color: "var(--foreground)",
    fontSize: 13,
    boxShadow: "0 24px 64px -24px rgba(0,0,0,.6)",
  },
  labelStyle: { color: "var(--foreground)", fontWeight: 600, marginBottom: 4 },
  itemStyle: { color: "var(--foreground)", fontFamily: "var(--font-mono)" },
} as const;

/** Ticks and domain for a log axis: whole powers of ten around the data. */
export function logAxis(values: number[]): { domain: [number, number]; ticks: number[] } | null {
  const pos = values.filter((v) => Number.isFinite(v) && v > 0);
  if (pos.length === 0) return null;
  const lo = Math.floor(Math.log10(Math.min(...pos)));
  let hi = Math.ceil(Math.log10(Math.max(...pos)));
  if (hi <= lo) hi = lo + 1;
  const ticks: number[] = [];
  for (let e = lo; e <= hi; e++) ticks.push(Number(`1e${e}`));
  return { domain: [Number(`1e${lo}`), Number(`1e${hi}`)], ticks };
}

/** Orders of magnitude between the smallest and largest positive value. */
export function orderSpan(values: number[]): number {
  const pos = values.filter((v) => Number.isFinite(v) && v > 0);
  if (pos.length < 2) return 0;
  return Math.log10(Math.max(...pos) / Math.min(...pos));
}

export function LogToggle({
  checked,
  onCheckedChange,
  hint,
}: {
  checked: boolean;
  onCheckedChange: (v: boolean) => void;
  /** Shown to explain why the toggle matters, e.g. "Values span 3 orders of magnitude". */
  hint?: string;
}) {
  const id = useId();
  return (
    <div className="flex min-h-11 items-center gap-2 sm:min-h-9">
      <Switch id={id} checked={checked} onCheckedChange={onCheckedChange} aria-describedby={hint ? `${id}-hint` : undefined} />
      <Label htmlFor={id} className="cursor-pointer">
        Log scale
      </Label>
      {hint ? (
        <span id={`${id}-hint`} className="sr-only">
          {hint}
        </span>
      ) : null}
    </div>
  );
}

/** Compact number for axis ticks: 1500 becomes 1.5k. Axis only; data tables show exact values. */
export function compactNumber(n: number): string {
  if (!Number.isFinite(n)) return "";
  const abs = Math.abs(n);
  if (abs >= 1_000_000) return `${+(n / 1_000_000).toPrecision(3)}M`;
  if (abs >= 1000) return `${+(n / 1000).toPrecision(3)}k`;
  if (abs >= 1) return `${+n.toPrecision(3)}`;
  if (abs === 0) return "0";
  return `${+n.toPrecision(2)}`;
}
