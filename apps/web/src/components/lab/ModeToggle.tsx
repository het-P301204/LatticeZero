"use client";

import { motion } from "motion/react";
import { useId } from "react";
import { SPRING, useReduced } from "@/components/lz/motion";
import { cn } from "@/lib/utils";

interface ModeToggleProps<T extends string> {
  label: string;
  value: T;
  onChange: (v: T) => void;
  options: { value: T; label: string }[];
}

/** Segmented radio group with a sliding highlight (shared `layoutId`). Arrow keys move the selection. */
export function ModeToggle<T extends string>({ label, value, onChange, options }: ModeToggleProps<T>) {
  const id = useId();
  const reduce = useReduced();
  return (
    <div
      role="radiogroup"
      aria-label={label}
      className="inline-flex w-full rounded-xl bg-muted p-1 sm:w-fit"
      onKeyDown={(e) => {
        const i = options.findIndex((o) => o.value === value);
        if (e.key === "ArrowRight" || e.key === "ArrowDown") onChange(options[(i + 1) % options.length].value);
        if (e.key === "ArrowLeft" || e.key === "ArrowUp") onChange(options[(i - 1 + options.length) % options.length].value);
      }}
    >
      {options.map((o) => {
        const active = o.value === value;
        return (
          <button
            key={o.value}
            type="button"
            role="radio"
            aria-checked={active}
            tabIndex={active ? 0 : -1}
            onClick={() => onChange(o.value)}
            className={cn(
              "relative min-h-11 flex-1 rounded-lg px-4 text-sm font-medium outline-none transition-colors focus-visible:ring-3 focus-visible:ring-ring/50 sm:min-h-9",
              active ? "text-foreground" : "text-muted-foreground hover:text-foreground",
            )}
          >
            {active ? (
              <motion.span
                layoutId={`mode-${id}`}
                transition={reduce ? { duration: 0 } : SPRING}
                className="absolute inset-0 rounded-lg bg-background shadow-sm dark:bg-input/40"
              />
            ) : null}
            <span className="relative">{o.label}</span>
          </button>
        );
      })}
    </div>
  );
}
