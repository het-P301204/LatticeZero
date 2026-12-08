"use client";

import { motion } from "motion/react";
import { EASE, useReduced } from "@/components/lz/motion";
import { cn } from "@/lib/utils";

export interface BarItem {
  label: string;
  count: number;
}

/**
 * Horizontal bars with the label and exact count as text on every row.
 * Bars grow from zero once on mount.
 */
export function BarList({
  items,
  emptyText,
  mono = true,
  ariaLabel,
  className,
}: {
  items: BarItem[];
  emptyText: string;
  /** Labels are algorithm or group names, so mono by default. */
  mono?: boolean;
  ariaLabel: string;
  className?: string;
}) {
  const reduce = useReduced();
  const max = Math.max(1, ...items.map((i) => i.count));
  if (items.length === 0) return <p className="text-sm text-muted-foreground">{emptyText}</p>;
  return (
    <ul aria-label={ariaLabel} className={cn("space-y-3", className)}>
      {items.map((it, i) => (
        <li key={it.label}>
          <div className="flex items-baseline justify-between gap-3 text-sm">
            <span className={cn("min-w-0 break-words", mono && "font-mono text-[0.8125rem]")}>{it.label}</span>
            <span className="shrink-0 font-mono tabular text-muted-foreground">{it.count}</span>
          </div>
          <div className="mt-1.5 h-2.5 overflow-hidden rounded-full bg-muted" aria-hidden>
            <motion.div
              className="h-full origin-left rounded-full bg-chart-1"
              style={{ width: `${(it.count / max) * 100}%` }}
              initial={reduce ? false : { scaleX: 0 }}
              animate={{ scaleX: 1 }}
              transition={{ duration: 0.6, ease: EASE, delay: 0.05 + i * 0.05 }}
            />
          </div>
        </li>
      ))}
    </ul>
  );
}
