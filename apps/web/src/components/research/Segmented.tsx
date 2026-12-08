"use client";

import { motion } from "motion/react";
import { useId, type ReactNode } from "react";
import { SPRING, useReduced } from "@/components/lz";
import { cn } from "@/lib/utils";

export interface SegmentedOption<T extends string> {
  value: T;
  label: ReactNode;
  disabled?: boolean;
}

interface SegmentedProps<T extends string> {
  options: readonly SegmentedOption<T>[];
  value: T;
  onValueChange: (value: T) => void;
  /** Accessible name of the group. */
  label: string;
  className?: string;
}

/** Single-choice pill control. The highlight slides between options (shared `layoutId`). */
export function Segmented<T extends string>({ options, value, onValueChange, label, className }: SegmentedProps<T>) {
  const uid = useId();
  const reduce = useReduced();
  return (
    <div
      role="radiogroup"
      aria-label={label}
      className={cn("inline-flex max-w-full flex-wrap gap-1 rounded-2xl bg-surface-2 p-1", className)}
    >
      {options.map((o) => {
        const active = o.value === value;
        return (
          <button
            key={o.value}
            type="button"
            role="radio"
            aria-checked={active}
            disabled={o.disabled}
            onClick={() => onValueChange(o.value)}
            onKeyDown={(e) => {
              const i = options.findIndex((x) => x.value === value);
              const step = e.key === "ArrowRight" || e.key === "ArrowDown" ? 1 : e.key === "ArrowLeft" || e.key === "ArrowUp" ? -1 : 0;
              if (!step) return;
              e.preventDefault();
              for (let k = 1; k <= options.length; k++) {
                const next = options[(i + step * k + options.length * k) % options.length];
                if (!next.disabled) {
                  onValueChange(next.value);
                  (e.currentTarget.parentElement?.querySelector(`[data-v="${CSS.escape(next.value)}"]`) as HTMLElement | null)?.focus();
                  break;
                }
              }
            }}
            tabIndex={active ? 0 : -1}
            data-v={o.value}
            className={cn(
              "relative inline-flex min-h-11 items-center gap-1.5 rounded-xl px-3.5 text-sm font-medium transition-colors outline-none focus-visible:ring-3 focus-visible:ring-ring/50 disabled:opacity-50 sm:min-h-9",
              active ? "text-foreground" : "text-muted-foreground hover:text-foreground",
            )}
          >
            {active ? (
              <motion.span
                layoutId={`seg-${uid}`}
                aria-hidden
                className="absolute inset-0 rounded-xl border border-border bg-surface"
                transition={reduce ? { duration: 0 } : SPRING}
              />
            ) : null}
            <span className="relative inline-flex items-center gap-1.5">{o.label}</span>
          </button>
        );
      })}
    </div>
  );
}
