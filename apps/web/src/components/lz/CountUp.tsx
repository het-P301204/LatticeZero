"use client";

import { animate, useInView, useMotionValue, useTransform, motion } from "motion/react";
import { useEffect, useRef } from "react";
import { formatBytes, formatInt, formatMs, formatPercent } from "@/lib/format";
import { EASE, useReduced } from "./motion";

/** Named formatters so server components can request formatting without passing functions. */
export type CountFormat = "int" | "ms" | "bytes" | "percent" | ((n: number) => string);

const FORMATTERS: Record<Exclude<CountFormat, (n: number) => string>, (n: number) => string> = {
  int: (n) => formatInt(Math.round(n)),
  ms: formatMs,
  bytes: (n) => formatBytes(Math.round(n)),
  percent: (n) => formatPercent(n),
};

interface CountUpProps {
  value: number;
  /** Named formatter (usable from server components) or a function. Defaults to `int`. */
  format?: CountFormat;
  /** Seconds. Default 0.8. */
  duration?: number;
  className?: string;
}

/**
 * Counts from 0 to `value` once, when first scrolled into view. Later value
 * changes apply immediately. Screen readers get the final value only.
 */
export function CountUp({ value, format = "int", duration = 0.8, className }: CountUpProps) {
  const fmt = typeof format === "function" ? format : FORMATTERS[format];
  const ref = useRef<HTMLSpanElement>(null);
  const inView = useInView(ref, { once: true, amount: 0.4 });
  const reduce = useReduced();
  const mv = useMotionValue(0);
  const text = useTransform(mv, (v) => fmt(v));
  const played = useRef(false);

  useEffect(() => {
    if (reduce) {
      mv.set(value);
      played.current = true;
      return;
    }
    if (!played.current) {
      if (!inView) return;
      played.current = true;
      const controls = animate(mv, value, { duration, ease: EASE });
      return () => controls.stop();
    }
    mv.set(value);
  }, [inView, reduce, value, duration, mv]);

  return (
    <span ref={ref} className={className}>
      <span className="sr-only">{fmt(value)}</span>
      <motion.span aria-hidden>{text}</motion.span>
    </span>
  );
}

