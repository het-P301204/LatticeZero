"use client";

import { motion } from "motion/react";
import { EASE, useReduced } from "@/components/lz/motion";
import { cn } from "@/lib/utils";

interface SegmentedBarProps {
  awarded: number;
  missing: number;
  unknown: number;
  className?: string;
}

/** Visual styles are distinguishable without colour: solid fill, diagonal hatch, dotted outline. */
const SEG = {
  awarded: "bg-primary",
  missing: "border border-border bg-[repeating-linear-gradient(135deg,transparent_0_4px,var(--border)_4px_6px)]",
  unknown: "border border-dashed border-muted-foreground/60 bg-transparent",
} as const;

/**
 * Awarded / missing / unknown points as one segmented bar, always accompanied by a text legend.
 * Segment widths are proportional to points.
 */
export function SegmentedBar({ awarded, missing, unknown, className }: SegmentedBarProps) {
  const reduce = useReduced();
  const total = awarded + missing + unknown;
  const items = [
    { key: "awarded", label: "Awarded", value: awarded },
    { key: "missing", label: "Missing", value: missing },
    { key: "unknown", label: "Unknown", value: unknown },
  ] as const;
  return (
    <div className={className}>
      <div
        role="img"
        aria-label={`${awarded} points awarded, ${missing} missing, ${unknown} unknown, of ${total}`}
        className="flex h-3 gap-0.5 overflow-hidden rounded-full"
      >
        {items.map((it, i) =>
          it.value > 0 ? (
            <motion.span
              key={it.key}
              data-segment={it.key}
              className={cn("block h-full origin-left rounded-full", SEG[it.key])}
              style={{ flexGrow: it.value, flexBasis: 0 }}
              initial={reduce ? false : { scaleX: 0 }}
              animate={{ scaleX: 1 }}
              transition={{ duration: 0.6, ease: EASE, delay: 0.1 + i * 0.1 }}
            />
          ) : null,
        )}
        {total === 0 ? <span className="block h-full flex-1 rounded-full bg-muted" /> : null}
      </div>
      <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
        {items.map((it) => (
          <li key={it.key} className="flex items-center gap-1.5">
            <span aria-hidden className={cn("size-2.5 rounded-full", SEG[it.key])} />
            <span className="tabular">
              {it.label} <span className="font-mono text-foreground">{it.value}</span>
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}
