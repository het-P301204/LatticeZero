"use client";

import { motion } from "motion/react";
import { useId } from "react";
import { cn } from "@/lib/utils";
import { CountUp } from "./CountUp";
import { EASE, useReduced } from "./motion";

interface ScoreRingProps {
  /** Score, or `null` when unknown (the ring stays empty and shows an em dash). */
  score: number | null;
  /** Upper bound. Default 100. */
  max?: number;
  /** Band name shown under the number, for example "Transitioning". Always text, never colour only. */
  band?: string;
  /** Diameter in px. Default 176. */
  size?: number;
  /** Small caption under the band, for example "coverage 90%". */
  caption?: string;
  className?: string;
}

/** Animated gauge: the arc sweeps to the value in the brand gradient and the number counts up. */
export function ScoreRing({ score, max = 100, band, size = 176, caption, className }: ScoreRingProps) {
  const gid = useId().replace(/:/g, "");
  const reduce = useReduced();
  const stroke = Math.max(8, Math.round(size * 0.075));
  const r = (size - stroke) / 2;
  const c = size / 2;
  const ratio = score === null ? 0 : Math.min(1, Math.max(0, score / max));
  const label = score === null ? "Score unavailable" : `Score ${Math.round(score)} of ${max}${band ? `, ${band}` : ""}`;

  return (
    <div className={cn("inline-flex flex-col items-center gap-3", className)}>
      <div className="relative" style={{ width: size, height: size }} role="img" aria-label={label}>
        <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} aria-hidden className="-rotate-90">
          <defs>
            <linearGradient id={`${gid}-g`} x1="0" y1="0" x2="1" y2="1">
              <stop offset="0" stopColor="#8B5CF6" />
              <stop offset="1" stopColor="#22D3EE" />
            </linearGradient>
          </defs>
          <circle cx={c} cy={c} r={r} fill="none" stroke="var(--border)" strokeWidth={stroke} />
          <motion.circle
            cx={c}
            cy={c}
            r={r}
            fill="none"
            stroke={`url(#${gid}-g)`}
            strokeWidth={stroke}
            strokeLinecap="round"
            initial={reduce ? false : { pathLength: 0 }}
            animate={{ pathLength: ratio }}
            transition={{ duration: 0.9, ease: EASE, delay: 0.1 }}
            style={{ opacity: ratio === 0 ? 0 : 1 }}
          />
        </svg>
        <div className="absolute inset-0 grid place-content-center text-center">
          <span className="font-display text-5xl leading-none font-bold tracking-[-0.02em] tabular" style={{ fontSize: size * 0.3 }}>
            {score === null ? "—" : <CountUp value={score} duration={0.9} />}
          </span>
          <span className="mt-1 text-xs text-muted-foreground">out of {max}</span>
        </div>
      </div>
      {band ? <p className="text-center text-base font-medium">{band}</p> : null}
      {caption ? <p className="-mt-2 text-center text-sm text-muted-foreground">{caption}</p> : null}
    </div>
  );
}
