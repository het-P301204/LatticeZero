"use client";

import { motion } from "motion/react";
import type { LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { EASE, useReduced } from "@/components/lz/motion";
import { cn } from "@/lib/utils";

export type Tone = "primary" | "accent" | "success" | "danger" | "warning" | "muted";

const TONE_BOX: Record<Tone, string> = {
  primary: "border-primary/40 bg-primary/10",
  accent: "border-accent/40 bg-accent/10",
  success: "border-success/40 bg-success/10",
  danger: "border-danger/40 bg-danger/10",
  warning: "border-warning/40 bg-warning/10",
  muted: "border-border bg-surface-2",
};
const TONE_BAR: Record<Tone, string> = {
  primary: "bg-primary",
  accent: "bg-accent",
  success: "bg-success",
  danger: "bg-danger",
  warning: "bg-warning",
  muted: "bg-muted-foreground/50",
};

/** Fade and scale in once. Under reduced motion it is simply present. */
export function Appear({ children, delay = 0, className }: { children: ReactNode; delay?: number; className?: string }) {
  const reduce = useReduced();
  return (
    <motion.div
      className={className}
      initial={reduce ? false : { opacity: 0, scale: 0.94, y: 6 }}
      animate={{ opacity: 1, scale: 1, y: 0 }}
      transition={{ duration: 0.35, ease: EASE, delay }}
    >
      {children}
    </motion.div>
  );
}

interface TileProps {
  title: string;
  sub?: ReactNode;
  icon?: LucideIcon;
  tone?: Tone;
  delay?: number;
  className?: string;
}

/** Rounded labelled box used to build module diagrams. */
export function Tile({ title, sub, icon: Icon, tone = "muted", delay = 0, className }: TileProps) {
  return (
    <Appear delay={delay} className={cn("rounded-2xl border px-4 py-3", TONE_BOX[tone], className)}>
      <div className="flex items-center gap-2 text-sm font-semibold">
        {Icon ? <Icon className="size-4 shrink-0" aria-hidden /> : null}
        {title}
      </div>
      {sub ? <div className="mt-1 text-xs leading-snug text-muted-foreground">{sub}</div> : null}
    </Appear>
  );
}

/** Horizontal bar that grows from zero. `value` is 0..1. */
export function Meter({ label, value, valueText, tone = "primary", delay = 0 }: { label: string; value: number; valueText?: string; tone?: Tone; delay?: number }) {
  const reduce = useReduced();
  return (
    <div>
      <div className="mb-1 flex items-baseline justify-between gap-3 text-sm">
        <span>{label}</span>
        {valueText ? <span className="font-mono text-xs tabular text-muted-foreground">{valueText}</span> : null}
      </div>
      <div className="h-3 overflow-hidden rounded-full bg-muted">
        <motion.div
          className={cn("h-full origin-left rounded-full", TONE_BAR[tone])}
          style={{ width: `${Math.max(1, Math.min(100, value * 100))}%` }}
          initial={reduce ? false : { scaleX: 0 }}
          animate={{ scaleX: 1 }}
          transition={{ duration: 0.6, ease: EASE, delay }}
        />
      </div>
    </div>
  );
}

/** Small arrow that draws itself. `dir` is the direction it points. */
export function Arrow({ dir = "right", label, delay = 0, className }: { dir?: "right" | "left" | "down" | "both"; label?: string; delay?: number; className?: string }) {
  const reduce = useReduced();
  const rot = dir === "left" ? 180 : dir === "down" ? 90 : 0;
  return (
    <div className={cn("flex flex-col items-center gap-1 text-xs text-muted-foreground", className)}>
      <svg width="64" height="20" viewBox="0 0 64 20" fill="none" aria-hidden style={{ transform: `rotate(${rot}deg)` }} className="stroke-current">
        <motion.path
          d={dir === "both" ? "M8 10 H56 M14 4 L8 10 L14 16 M50 4 L56 10 L50 16" : "M4 10 H58 M50 3 L58 10 L50 17"}
          strokeWidth={2}
          strokeLinecap="round"
          strokeLinejoin="round"
          initial={reduce ? false : { pathLength: 0 }}
          animate={{ pathLength: 1 }}
          transition={{ duration: 0.5, ease: EASE, delay }}
        />
      </svg>
      {label ? <span className="text-center">{label}</span> : null}
    </div>
  );
}
