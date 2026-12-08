"use client";

import { motion } from "motion/react";
import { Check, Circle, LoaderCircle, X, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "@/lib/utils";
import { SizeBadge, TimingBadge } from "./badges";
import { ExplainPanel } from "./ExplainPanel";
import { EASE, useReduced } from "./motion";

export type TraceStatus = "pending" | "running" | "done" | "error";

interface TraceListProps {
  /** Accessible name for the trace (for example "Encryption steps"). */
  label?: string;
  className?: string;
  children: ReactNode;
}

/**
 * Vertical operation trace. Render `TraceStep`s as operations complete: each
 * slides in on mount. Announced politely to screen readers as steps are added.
 */
export function TraceList({ label = "Operation trace", className, children }: TraceListProps) {
  return (
    <ol aria-label={label} aria-live="polite" aria-relevant="additions text" className={cn("relative", className)}>
      {children}
    </ol>
  );
}

const STATUS_TEXT: Record<TraceStatus, string> = {
  pending: "Waiting",
  running: "Running",
  done: "Completed",
  error: "Failed",
};

interface TraceStepProps {
  /** Operation icon (Lucide). */
  icon?: LucideIcon;
  /** Operation name, for example "Encapsulate". */
  title: ReactNode;
  /** Defaults to `done`. */
  status?: TraceStatus;
  /** Real measured duration in milliseconds. */
  timingMs?: number | null;
  /** Byte size produced or consumed by the step. */
  bytes?: number | null;
  /** Short line shown under the title (for example the algorithm or a fingerprint). */
  detail?: ReactNode;
  /** Title of the expandable explanation. Defaults to "What happened". */
  explainTitle?: string;
  /** Content for the expandable `ExplainPanel`. Omit for no explanation. */
  children?: ReactNode;
}

const NODE: Record<TraceStatus, string> = {
  pending: "border-border bg-surface-2 text-muted-foreground",
  running: "border-primary/50 bg-primary/12 text-primary-text",
  done: "border-success/40 bg-success/12 text-success",
  error: "border-danger/40 bg-danger/12 text-danger",
};

/** One step in a `TraceList`: icon node, name, status, timing and size badges, and an optional explanation. */
export function TraceStep({
  icon: Icon,
  title,
  status = "done",
  timingMs,
  bytes,
  detail,
  explainTitle,
  children,
}: TraceStepProps) {
  const reduce = useReduced();
  const Glyph = Icon ?? Circle;
  return (
    <motion.li
      initial={reduce ? false : { opacity: 0, x: -10 }}
      animate={{ opacity: 1, x: 0 }}
      transition={{ duration: 0.26, ease: EASE }}
      className="relative flex gap-4 pb-5 last:pb-0 last:[&>.trace-line]:hidden"
      data-status={status}
    >
      <span aria-hidden className="trace-line absolute top-10 bottom-0 left-[18px] w-px bg-border" />
      <span className={cn("relative grid size-9 shrink-0 place-items-center rounded-full border", NODE[status])}>
        {status === "running" ? (
          <LoaderCircle className="size-[18px] animate-spin" aria-hidden />
        ) : (
          <Glyph className="size-[18px]" aria-hidden />
        )}
        {status === "done" || status === "error" ? (
          <span
            aria-hidden
            className={cn(
              "absolute -right-1 -bottom-1 grid size-4 place-items-center rounded-full text-[0px] ring-2 ring-surface",
              status === "done" ? "bg-success text-background" : "bg-danger text-background",
            )}
          >
            {status === "done" ? <Check className="size-2.5" strokeWidth={3.5} /> : <X className="size-2.5" strokeWidth={3.5} />}
          </span>
        ) : null}
      </span>
      <div className="min-w-0 flex-1 space-y-2 pt-0.5">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
          <p className="font-medium">{title}</p>
          <span className={cn("text-xs", status === "error" ? "font-medium text-danger" : "text-muted-foreground")}>
            {STATUS_TEXT[status]}
          </span>
          {timingMs !== undefined && timingMs !== null ? <TimingBadge ms={timingMs} /> : null}
          {bytes !== undefined && bytes !== null ? <SizeBadge bytes={bytes} /> : null}
        </div>
        {detail ? <div className="text-sm text-muted-foreground">{detail}</div> : null}
        {children ? <ExplainPanel title={explainTitle}>{children}</ExplainPanel> : null}
      </div>
    </motion.li>
  );
}
