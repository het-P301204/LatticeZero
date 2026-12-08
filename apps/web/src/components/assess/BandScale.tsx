"use client";

import { motion } from "motion/react";
import { Check } from "lucide-react";
import { EASE, useReduced } from "@/components/lz/motion";
import { cn } from "@/lib/utils";
import { BANDS } from "./meta";

/** Opacity ramp so the five ordered bands read as a sequence without relying on hue. */
const RAMP = [0.18, 0.32, 0.5, 0.72, 1];

/**
 * 0 to 100 scale split into the five readiness bands, with a marker at the score.
 * The band names are listed as text under the bar, with the current one marked.
 */
export function BandScale({ score, bandId }: { score: number; bandId: string }) {
  const reduce = useReduced();
  const pos = Math.max(0, Math.min(100, score));
  return (
    <div>
      <div className="relative pt-9 pb-1">
        <motion.div
          className="absolute top-0 z-10 -translate-x-1/2"
          style={{ left: `${pos}%` }}
          initial={reduce ? false : { left: "0%", opacity: 0 }}
          animate={{ left: `${pos}%`, opacity: 1 }}
          transition={{ duration: 0.9, ease: EASE, delay: 0.2 }}
        >
          <div className="flex flex-col items-center" data-testid="band-marker">
            <span className="rounded-full bg-foreground px-2.5 py-0.5 font-mono text-xs font-medium text-background tabular">
              {Math.round(score)}
            </span>
            <span aria-hidden className="size-0 border-x-[5px] border-t-[6px] border-x-transparent border-t-foreground" />
          </div>
        </motion.div>
        <div className="flex h-3.5 gap-1" aria-hidden>
          {BANDS.map((b, i) => (
            <span
              key={b.id}
              className="rounded-full bg-primary"
              style={{ flexGrow: b.range[1] - b.range[0] + 1, opacity: RAMP[i] }}
            />
          ))}
        </div>
        <div className="mt-1 flex justify-between font-mono text-xs text-muted-foreground tabular" aria-hidden>
          <span>0</span>
          <span>100</span>
        </div>
      </div>
      <ol className="mt-3 grid grid-cols-1 gap-x-6 gap-y-1.5 text-sm sm:grid-cols-2" aria-label="Readiness bands">
        {BANDS.map((b) => {
          const current = b.id === bandId;
          return (
            <li key={b.id} aria-current={current ? "true" : undefined} className={cn("flex items-start gap-2", current ? "font-medium text-foreground" : "text-muted-foreground")}>
              {current ? (
                <Check className="mt-0.5 size-4 shrink-0 text-primary-text" aria-hidden />
              ) : (
                <span className="size-4 shrink-0" aria-hidden />
              )}
              {/* Inline text so a narrow column wraps between whole pieces, never inside the range. */}
              <span className="min-w-0">
                {b.label}{" "}
                <span className="font-mono text-xs whitespace-nowrap tabular">
                  {b.range[0]}–{b.range[1]}
                </span>
                {current ? <span className="ml-1.5 text-xs whitespace-nowrap text-primary-text">(this scan)</span> : null}
              </span>
            </li>
          );
        })}
      </ol>
    </div>
  );
}
