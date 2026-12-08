"use client";

import { motion } from "motion/react";
import type { ReactNode } from "react";
import { EASE, useReduced } from "@/components/lz/motion";

/** Route transition: a subtle opacity fade (no transform), instant under reduced motion. */
export default function Template({ children }: { children: ReactNode }) {
  const reduce = useReduced();
  return (
    <motion.div
      initial={reduce ? false : { opacity: 0 }}
      animate={{ opacity: 1 }}
      transition={{ duration: 0.18, ease: EASE }}
    >
      {children}
    </motion.div>
  );
}
