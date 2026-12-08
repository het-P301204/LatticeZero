"use client";

import { motion, useReducedMotion, type HTMLMotionProps, type Variants } from "motion/react";
import type { ReactNode } from "react";

/** easeOutQuint-like curve used for every enter transition (docs/DESIGN.md §5). */
export const EASE = [0.22, 1, 0.36, 1] as const;
/** Spring for layout and toggle motion. */
export const SPRING = { type: "spring", stiffness: 380, damping: 32 } as const;

export const DURATION = { micro: 0.15, standard: 0.24, long: 0.6 } as const;

/** `true` when the user prefers reduced motion. Components should skip transforms when it is. */
export function useReduced(): boolean {
  return useReducedMotion() ?? false;
}

interface RevealProps extends Omit<HTMLMotionProps<"div">, "initial" | "animate" | "transition" | "children"> {
  children: ReactNode;
  /** Seconds before the entrance starts. */
  delay?: number;
  /** Vertical rise in px (ignored under reduced motion). */
  y?: number;
}

/**
 * Fade and rise on mount (220-280ms). Use for the page's one orchestrated moment,
 * not for every section. Renders instantly under reduced motion.
 */
export function Reveal({ children, delay = 0, y = 8, ...rest }: RevealProps) {
  const reduce = useReduced();
  return (
    <motion.div
      initial={reduce ? false : { opacity: 0, y }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: DURATION.standard, ease: EASE, delay }}
      {...rest}
    >
      {children}
    </motion.div>
  );
}

const containerVariants = (stagger: number, delay: number): Variants => ({
  hidden: {},
  show: { transition: { staggerChildren: stagger, delayChildren: delay } },
});

const itemVariants = (y: number): Variants => ({
  hidden: { opacity: 0, y },
  show: { opacity: 1, y: 0, transition: { duration: DURATION.standard, ease: EASE } },
});

interface StaggerProps extends Omit<HTMLMotionProps<"div">, "initial" | "animate" | "variants" | "children"> {
  children: ReactNode;
  /** Seconds between children (default 0.05). */
  stagger?: number;
  delay?: number;
}

/** Container that staggers its `StaggerItem` children in on mount. */
export function Stagger({ children, stagger = 0.05, delay = 0, ...rest }: StaggerProps) {
  const reduce = useReduced();
  return (
    <motion.div
      variants={containerVariants(stagger, delay)}
      initial={reduce ? false : "hidden"}
      animate="show"
      {...rest}
    >
      {children}
    </motion.div>
  );
}

interface StaggerItemProps extends Omit<HTMLMotionProps<"div">, "variants" | "children"> {
  children: ReactNode;
  y?: number;
}

/** Child of `Stagger`; fades and rises in sequence. */
export function StaggerItem({ children, y = 8, ...rest }: StaggerItemProps) {
  const reduce = useReduced();
  return (
    <motion.div variants={itemVariants(reduce ? 0 : y)} {...rest}>
      {children}
    </motion.div>
  );
}
