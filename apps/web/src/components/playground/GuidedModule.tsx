"use client";

import { AnimatePresence, motion } from "motion/react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { useState, type KeyboardEvent, type ReactNode } from "react";
import { StatusPill, type StatusTone } from "@/components/lz/badges";
import { EASE, SPRING, useReduced } from "@/components/lz/motion";
import { Panel } from "@/components/lz/Panel";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

export interface GuidedStep {
  id: string;
  title: string;
  body: ReactNode;
  visual: ReactNode;
}

interface GuidedModuleProps {
  title: string;
  description: string;
  steps: GuidedStep[];
  /** Honest label for the visuals. */
  badge?: { text: string; tone: StatusTone };
  /** Extra controls above the stage (method pickers and so on). */
  controls?: ReactNode;
  /** Content under the stage (notes, links). */
  footer?: ReactNode;
}

/** Shared frame for the lighter modules: stage, previous/next, step dots and a live announcement. */
export function GuidedModule({ title, description, steps, badge = { text: "Illustration", tone: "neutral" }, controls, footer }: GuidedModuleProps) {
  const reduce = useReduced();
  const [i, setI] = useState(0);
  const step = steps[Math.min(i, steps.length - 1)];
  const last = i >= steps.length - 1;

  function onKeyDown(e: KeyboardEvent<HTMLElement>) {
    if ((e.target as HTMLElement).closest('input, textarea, select, [role="slider"], [role="tab"]')) return;
    if (e.key === "ArrowRight") setI((n) => Math.min(steps.length - 1, n + 1));
    else if (e.key === "ArrowLeft") setI((n) => Math.max(0, n - 1));
    else return;
    e.preventDefault();
  }

  return (
    <section aria-label={title} onKeyDown={onKeyDown} className="space-y-4">
      <p className="sr-only" aria-live="polite" aria-atomic="true">
        Step {i + 1} of {steps.length}: {step.title}
      </p>
      <Panel title={title} description={description} actions={<StatusPill tone={badge.tone}>{badge.text}</StatusPill>} padding="lg">
        {controls ? <div className="mb-4">{controls}</div> : null}
        <div className="min-h-64 overflow-hidden rounded-3xl border border-border/60 bg-gradient-to-b from-surface-2/60 to-surface p-4 sm:p-6">
          <AnimatePresence mode="wait" initial={false}>
            <motion.div
              key={step.id}
              initial={reduce ? false : { opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              exit={reduce ? { opacity: 0, transition: { duration: 0 } } : { opacity: 0, transition: { duration: 0.12 } }}
              transition={{ duration: 0.26, ease: EASE }}
            >
              {step.visual}
            </motion.div>
          </AnimatePresence>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-3">
          <Button type="button" variant="outline" className="h-11 gap-1.5 px-3 sm:h-10" onClick={() => setI(i - 1)} disabled={i === 0}>
            <ChevronLeft /> Previous
          </Button>
          <Button type="button" className="h-11 gap-1.5 px-3 sm:h-10" onClick={() => setI(i + 1)} disabled={last}>
            Next <ChevronRight />
          </Button>
          <ol className="ml-auto flex items-center gap-1" aria-label="Steps">
            {steps.map((s, n) => (
              <li key={s.id}>
                <button
                  type="button"
                  onClick={() => setI(n)}
                  aria-label={`Go to step ${n + 1}: ${s.title}`}
                  aria-current={n === i ? "step" : undefined}
                  className="relative grid size-9 place-items-center rounded-full outline-none focus-visible:ring-3 focus-visible:ring-ring/50"
                >
                  {n === i ? <motion.span layoutId={`dot-${title}`} transition={reduce ? { duration: 0 } : SPRING} className="absolute inset-0.5 rounded-full bg-brand-gradient" /> : null}
                  <span className={cn("relative font-mono text-xs tabular", n === i ? "font-semibold text-white" : "text-muted-foreground")}>{n + 1}</span>
                </button>
              </li>
            ))}
          </ol>
        </div>
      </Panel>

      <Panel padding="lg">
        <p className="text-xs font-semibold tracking-wide text-primary-text uppercase">
          Step {i + 1} of {steps.length}
        </p>
        <h3 className="mt-1 text-xl">{step.title}</h3>
        <div className="mt-2 max-w-[75ch] space-y-2 text-sm leading-relaxed text-muted-foreground">{step.body}</div>
        {footer ? <div className="mt-4">{footer}</div> : null}
      </Panel>
    </section>
  );
}
