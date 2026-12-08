"use client";

import { motion } from "motion/react";
import type { ReactNode } from "react";
import { cn } from "@/lib/utils";
import { DURATION, EASE, useReduced } from "./motion";

interface PageHeaderProps {
  /** Page title: the single `h1`. Sentence case. */
  title: ReactNode;
  /** One or two sentences, at most about 65 characters wide. */
  description?: ReactNode;
  /** Primary actions aligned to the right on wide screens. */
  actions?: ReactNode;
  className?: string;
}

/**
 * Page title block. It plays the page's one entrance (fade and rise, 240ms).
 * Wrap the first content block in `<Reveal delay={0.05}>` to complete the sequence.
 */
export function PageHeader({ title, description, actions, className }: PageHeaderProps) {
  const reduce = useReduced();
  return (
    <motion.header
      initial={reduce ? false : { opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: DURATION.standard, ease: EASE }}
      className={cn("mb-8 flex flex-wrap items-end justify-between gap-x-6 gap-y-4", className)}
    >
      <div className="min-w-0 max-w-[65ch]">
        <h1>{title}</h1>
        {description ? <p className="mt-2 text-base text-muted-foreground">{description}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </motion.header>
  );
}
