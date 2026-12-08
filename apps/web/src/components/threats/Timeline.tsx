"use client";

import { motion } from "motion/react";
import { EASE, SPRING, useReduced } from "@/components/lz/motion";
import { cn } from "@/lib/utils";
import { timelineLayout, type MoscaInput, type TimelinePoint } from "./model";

export interface PolicyTick {
  /** Years from today. */
  years: number;
  label: string;
}

interface TimelineProps {
  input: Pick<MoscaInput, "x" | "y" | "z">;
  /** Calendar year used to turn years into dates in the legend. */
  currentYear: number;
  policy?: PolicyTick[];
}

const SHORT: Record<TimelinePoint["id"], string> = { today: "Today", migration: "Migrated", required: "Safe until", crqc: "CRQC?" };
const DOT: Record<TimelinePoint["id"], string> = {
  today: "bg-foreground",
  migration: "bg-primary",
  required: "bg-accent",
  crqc: "bg-warning",
};

/** Today, migration complete, end of the confidentiality need, and the user's hypothetical CRQC, with the exposure window highlighted. */
export function Timeline({ input, currentYear, policy = [] }: TimelineProps) {
  const reduce = useReduced();
  const layout = timelineLayout(input);
  const spring = reduce ? { duration: 0 } : SPRING;
  const pct = (n: number) => `${n * 100}%`;
  const exposureYears = Math.max(0, input.x + input.y - input.z);

  const summary = `Timeline over ${layout.axisMax} years. ${layout.points
    .map((p) => `${p.label}: ${p.years === 0 ? "now" : `in ${p.years} years`}`)
    .join(". ")}. ${layout.exposure ? `Exposure window of about ${exposureYears} years.` : "No exposure window."}`;

  return (
    <div>
      <div role="img" aria-label={summary} className="relative mx-2 h-32 select-none">
        {/* Axis */}
        <div className="absolute inset-x-0 top-1/2 h-2 -translate-y-1/2 rounded-full bg-muted" />
        {/* Migration span */}
        <motion.div
          className="absolute top-1/2 h-2 -translate-y-1/2 rounded-full bg-primary/35"
          initial={false}
          animate={{ left: "0%", width: pct(layout.points[1].at) }}
          transition={spring}
        />
        {/* Confidentiality need (Y to X+Y) */}
        <motion.div
          className="absolute top-1/2 h-2 -translate-y-1/2 rounded-full bg-accent/45"
          initial={false}
          animate={{ left: pct(layout.points[1].at), width: pct(layout.points[2].at - layout.points[1].at) }}
          transition={spring}
        />
        {/* Exposure window */}
        {layout.exposure ? (
          <motion.div
            key="exposure"
            className="absolute top-1/2 h-5 -translate-y-1/2 rounded-md border border-danger/60 bg-danger/30"
            style={{ backgroundImage: "repeating-linear-gradient(135deg, transparent 0 5px, color-mix(in oklab, var(--danger) 35%, transparent) 5px 7px)" }}
            initial={reduce ? false : { opacity: 0, scaleY: 0.4 }}
            animate={{ opacity: 1, scaleY: 1, left: pct(layout.exposure.from), width: pct(layout.exposure.to - layout.exposure.from) }}
            transition={{ ...spring, opacity: { duration: 0.2, ease: EASE } }}
          />
        ) : null}
        {/* Policy ticks */}
        {policy
          .filter((p) => p.years >= 0 && p.years <= layout.axisMax)
          .map((p) => (
            <motion.div key={p.label} className="absolute top-1/2 mt-3 flex -translate-x-1/2 flex-col items-center" initial={false} animate={{ left: pct(p.years / layout.axisMax) }} transition={spring}>
              <span className="h-3 w-px border-l border-dashed border-muted-foreground" />
              <span className="mt-0.5 text-[10px] whitespace-nowrap text-muted-foreground">{p.label}</span>
            </motion.div>
          ))}
        {/* Markers */}
        {layout.points.map((p, i) => {
          const above = i % 2 === 0;
          return (
            <motion.div
              key={p.id}
              className={cn("absolute top-1/2 flex -translate-x-1/2 flex-col items-center", above ? "-translate-y-full pb-3" : "pt-3")}
              style={{ marginTop: above ? -6 : 6 }}
              initial={false}
              animate={{ left: pct(p.at) }}
              transition={spring}
            >
              {above ? <span className="mb-1 text-xs font-medium whitespace-nowrap">{SHORT[p.id]}</span> : null}
              <span className={cn("size-3.5 rounded-full border-2 border-surface", DOT[p.id])} />
              {!above ? <span className="mt-1 text-xs font-medium whitespace-nowrap">{SHORT[p.id]}</span> : null}
            </motion.div>
          );
        })}
      </div>

      <ul className="mt-2 grid gap-2 text-sm sm:grid-cols-2">
        {layout.points.map((p) => (
          <li key={p.id} className="flex items-start gap-2">
            <span className={cn("mt-1.5 size-2.5 shrink-0 rounded-full", DOT[p.id])} aria-hidden />
            <span>
              <span className="text-muted-foreground">{p.label}:</span>{" "}
              <span className="font-mono tabular">
                {p.years === 0 ? "now" : `+${p.years} y`} ({currentYear + p.years})
              </span>
            </span>
          </li>
        ))}
        <li className="flex items-start gap-2 sm:col-span-2">
          <span className="mt-1.5 size-2.5 shrink-0 rounded-sm border border-danger/60 bg-danger/30" aria-hidden />
          <span>
            <span className="text-muted-foreground">Exposure window:</span>{" "}
            <span className="font-mono tabular">{layout.exposure ? `about ${exposureYears} years` : "none under these assumptions"}</span>
          </span>
        </li>
      </ul>
    </div>
  );
}
