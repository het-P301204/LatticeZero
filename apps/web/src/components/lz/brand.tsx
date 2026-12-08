"use client";

import { motion } from "motion/react";
import { useId } from "react";
import { cn } from "@/lib/utils";
import { EASE, useReduced } from "./motion";

/* Skewed 4x4 lattice: point(i, j) = ORIGIN + i*B1 + j*B2 inside a 64x64 tile. */
const ORIGIN = { x: 11.5, y: 50 };
const B1 = { x: 10, y: -2 };
const B2 = { x: 3.5, y: -10 };
const point = (i: number, j: number) => ({ x: ORIGIN.x + i * B1.x + j * B2.x, y: ORIGIN.y + i * B1.y + j * B2.y });

const VECTOR_FROM = point(1, 1);
const VECTOR_TO = point(1, 2);
const LATTICE = Array.from({ length: 16 }, (_, n) => ({ i: n % 4, j: Math.floor(n / 4) })).filter(
  ({ i, j }) => !(i === 1 && (j === 1 || j === 2)),
);

interface BrandMarkProps {
  /** Rendered size in px (square). Crisp from 20 to 64. */
  size?: number;
  /** Play a short draw-in of the basis vector on mount (skipped under reduced motion). */
  animate?: boolean;
  className?: string;
  /** Accessible name; the mark is decorative (`aria-hidden`) when omitted. */
  title?: string;
}

/**
 * The LatticeZero glyph: a rounded tile holding a small skewed lattice of dots
 * with one short basis vector in the violet to cyan gradient.
 */
export function BrandMark({ size = 32, animate = false, className, title }: BrandMarkProps) {
  const gid = useId().replace(/:/g, "");
  const reduce = useReduced();
  const draw = animate && !reduce;
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      className={cn("shrink-0", className)}
      role={title ? "img" : undefined}
      aria-label={title}
      aria-hidden={title ? undefined : true}
      focusable="false"
    >
      <defs>
        <linearGradient id={`${gid}-g`} x1={VECTOR_FROM.x} y1={VECTOR_FROM.y} x2={VECTOR_TO.x} y2={VECTOR_TO.y} gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#8B5CF6" />
          <stop offset="1" stopColor="#22D3EE" />
        </linearGradient>
      </defs>
      <rect x="2" y="2" width="60" height="60" rx="18" fill="var(--surface-2)" stroke="var(--border)" strokeWidth="1.5" />
      <g fill="var(--muted-foreground)" opacity="0.75">
        {LATTICE.map(({ i, j }) => {
          const p = point(i, j);
          return <circle key={`${i}-${j}`} cx={p.x} cy={p.y} r="2.2" />;
        })}
      </g>
      <motion.line
        x1={VECTOR_FROM.x}
        y1={VECTOR_FROM.y}
        x2={VECTOR_TO.x}
        y2={VECTOR_TO.y}
        stroke={`url(#${gid}-g)`}
        strokeWidth="3.4"
        strokeLinecap="round"
        initial={draw ? { pathLength: 0 } : false}
        animate={{ pathLength: 1 }}
        transition={{ duration: 0.6, ease: EASE, delay: 0.1 }}
      />
      <circle cx={VECTOR_FROM.x} cy={VECTOR_FROM.y} r="3.2" fill="#8B5CF6" />
      <motion.circle
        cx={VECTOR_TO.x}
        cy={VECTOR_TO.y}
        r="3.2"
        fill="#22D3EE"
        initial={draw ? { opacity: 0, scale: 0.4 } : false}
        animate={{ opacity: 1, scale: 1 }}
        transition={{ duration: 0.3, ease: EASE, delay: 0.55 }}
        style={{ transformBox: "fill-box", transformOrigin: "center" }}
      />
    </svg>
  );
}

interface WordmarkProps {
  className?: string;
}

/** "Lattice" in foreground, "Zero" in the violet text tone. Sora 700. */
export function Wordmark({ className }: WordmarkProps) {
  return (
    <span className={cn("font-display font-bold tracking-[-0.02em] text-foreground", className)}>
      Lattice<span className="text-primary-text">Zero</span>
    </span>
  );
}

/** Mark + wordmark lockup, linking home when `href` is given. */
export function BrandLockup({ size = 32, className, animate }: { size?: number; className?: string; animate?: boolean }) {
  return (
    <span className={cn("inline-flex items-center gap-2.5", className)}>
      <BrandMark size={size} animate={animate} />
      <Wordmark className="text-[1.15rem]" />
    </span>
  );
}
