"use client";

import { useEffect, useRef } from "react";
import { cn } from "@/lib/utils";

interface LatticeFieldProps {
  className?: string;
  /** Maximum number of points. Defaults to 70 below 640px and 190 above (docs/DESIGN.md §5). */
  maxPoints?: number;
  /** Fade the field out toward this edge so overlaid text stays legible. */
  fade?: "bottom" | "left" | "none";
  /**
   * Show the closest-vector search: a target point (the pointer, or a slow autonomous
   * wanderer) joined to its nearest lattice point — the hard problem behind lattice crypto,
   * drawn as an illustration.
   */
  interactive?: boolean;
}

interface Pt {
  i: number;
  j: number;
  phase: number;
}

const MASKS: Record<NonNullable<LatticeFieldProps["fade"]>, string | undefined> = {
  bottom: "linear-gradient(to bottom, black 35%, transparent 100%)",
  left: "linear-gradient(to left, black 45%, transparent 98%)",
  none: undefined,
};

function cssColor(name: string, fallback: string) {
  const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return v || fallback;
}

// Basis directions give the skew: b1 mostly horizontal, b2 steep and leaning right.
const R1 = { x: 1, y: 0.2 };
const R2 = { x: 0.34, y: -0.92 };

/** Integer coordinates of a skewed lattice covering `w`×`h` (with a one-cell margin), ≤ `cap` points. */
function buildLattice(w: number, h: number, cap: number) {
  const det = Math.abs(R1.x * R2.y - R1.y * R2.x);
  let s = Math.sqrt((w * h) / (cap * det * 0.9));
  for (let attempt = 0; attempt < 10; attempt++) {
    const b1 = { x: R1.x * s, y: R1.y * s };
    const b2 = { x: R2.x * s, y: R2.y * s };
    const pts: Pt[] = [];
    const span = Math.ceil((Math.max(w, h) / s) * 1.6) + 3;
    const cx = w * 0.5;
    const cy = h * 0.5;
    const m = s * 1.2;
    for (let i = -span; i <= span; i++) {
      for (let j = -span; j <= span; j++) {
        const x = cx + i * b1.x + j * b2.x;
        const y = cy + i * b1.y + j * b2.y;
        if (x < -m || x > w + m || y < -m || y > h + m) continue;
        pts.push({ i, j, phase: i * 0.71 + j * 1.31 });
      }
    }
    if (pts.length <= cap * 1.35) return { pts, b1, b2, s, cx, cy };
    s *= 1.07;
  }
  return { pts: [] as Pt[], b1: { x: s, y: 0 }, b2: { x: 0, y: s }, s, cx: w / 2, cy: h / 2 };
}

/**
 * Decorative canvas: a drifting skewed lattice whose points breathe, faint mesh edges along
 * both basis vectors, and (optionally) a closest-vector search that follows the pointer.
 * Pauses off-screen and in hidden tabs, draws one static frame under
 * `prefers-reduced-motion`, is DPR-aware and cleans up on unmount.
 * Absolutely positioned: put it in a `relative` parent.
 */
export function LatticeField({ className, maxPoints, fade = "bottom", interactive = true }: LatticeFieldProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    const ctx = canvas?.getContext("2d");
    const parent = canvas?.parentElement;
    if (!canvas || !ctx || !parent) return;

    const reducedQuery = window.matchMedia("(prefers-reduced-motion: reduce)");
    let reduced = reducedQuery.matches;
    let visible = true;
    let raf = 0;
    let width = 0;
    let height = 0;
    let lattice = buildLattice(1, 1, 1);
    let dotColor = "#9a9ab2";
    let vecA = "#8b5cf6";
    let vecB = "#22d3ee";
    let dark = true;
    const started = performance.now();
    // Pointer target in canvas coordinates; null = autonomous wanderer.
    let pointer: { x: number; y: number } | null = null;
    // Smoothed target for fluid motion.
    const target = { x: 0, y: 0, ready: false };

    const readColors = () => {
      dotColor = cssColor("--muted-foreground", dotColor);
      vecA = cssColor("--primary", vecA);
      vecB = cssColor("--accent", vecB);
      dark = document.documentElement.classList.contains("dark");
    };

    const draw = (now: number) => {
      const t = reduced ? 0 : (now - started) / 1000;
      const { b1, b2, cx, cy, pts } = lattice;
      // Seamless drift: translating by a fraction of a basis vector and wrapping at 1 maps the
      // lattice onto itself, so the motion never "jumps".
      const f1 = reduced ? 0 : (t * 0.018) % 1;
      const f2 = reduced ? 0 : (t * 0.011) % 1;
      const ox = cx + f1 * b1.x + f2 * b2.x;
      const oy = cy + f1 * b1.y + f2 * b2.y;
      const px = (p: Pt) => ox + p.i * b1.x + p.j * b2.x;
      const py = (p: Pt) => oy + p.i * b1.y + p.j * b2.y;

      ctx.clearRect(0, 0, width, height);

      // Mesh edges along b1 and b2 (one path → one stroke call).
      ctx.globalAlpha = dark ? 0.09 : 0.06;
      ctx.strokeStyle = dotColor;
      ctx.lineWidth = 1;
      ctx.beginPath();
      for (const p of pts) {
        const x = px(p);
        const y = py(p);
        ctx.moveTo(x, y);
        ctx.lineTo(x + b1.x, y + b1.y);
        ctx.moveTo(x, y);
        ctx.lineTo(x + b2.x, y + b2.y);
      }
      ctx.stroke();

      // Target for the closest-vector illustration.
      let nearest: Pt | null = null;
      // On narrow layouts the hero copy spans the field, so only the pointer drives the search.
      if (interactive && pts.length > 0 && (pointer || width >= 960)) {
        const goal = pointer ?? {
          x: width * (0.78 + 0.12 * Math.sin(t * 0.23)),
          y: height * (0.42 + 0.22 * Math.sin(t * 0.31 + 1.2)),
        };
        if (!target.ready || reduced) {
          target.x = goal.x;
          target.y = goal.y;
          target.ready = true;
        } else {
          target.x += (goal.x - target.x) * 0.12;
          target.y += (goal.y - target.y) * 0.12;
        }
        let best = Infinity;
        for (const p of pts) {
          const d = (px(p) - target.x) ** 2 + (py(p) - target.y) ** 2;
          if (d < best) {
            best = d;
            nearest = p;
          }
        }
      }

      // Points — brighter near the target.
      ctx.fillStyle = dotColor;
      for (const p of pts) {
        const x = px(p);
        const y = py(p);
        const breathe = Math.sin(t * 0.9 + p.phase);
        let boost = 0;
        if (nearest && target.ready) {
          const d = Math.hypot(x - target.x, y - target.y);
          boost = Math.max(0, 1 - d / (lattice.s * 2.6));
        }
        ctx.globalAlpha = Math.min(1, 0.42 + 0.18 * breathe + 0.45 * boost);
        ctx.beginPath();
        ctx.arc(x, y, 1.6 + 0.45 * breathe + 1.1 * boost, 0, Math.PI * 2);
        ctx.fill();
      }

      if (nearest) {
        const nx = px(nearest);
        const ny = py(nearest);
        // Basis vectors from the nearest point (violet = b1, cyan = b2).
        ctx.lineCap = "round";
        ctx.lineWidth = 2;
        ctx.globalAlpha = 0.85;
        ctx.strokeStyle = vecA;
        ctx.beginPath();
        ctx.moveTo(nx, ny);
        ctx.lineTo(nx + b1.x, ny + b1.y);
        ctx.stroke();
        ctx.strokeStyle = vecB;
        ctx.beginPath();
        ctx.moveTo(nx, ny);
        ctx.lineTo(nx + b2.x, ny + b2.y);
        ctx.stroke();

        // Error vector from target to the closest lattice point (dashed gradient).
        const grad = ctx.createLinearGradient(target.x, target.y, nx, ny);
        grad.addColorStop(0, vecB);
        grad.addColorStop(1, vecA);
        ctx.setLineDash([3, 4]);
        ctx.lineDashOffset = reduced ? 0 : -t * 12;
        ctx.strokeStyle = grad;
        ctx.lineWidth = 1.5;
        ctx.globalAlpha = 0.9;
        ctx.beginPath();
        ctx.moveTo(target.x, target.y);
        ctx.lineTo(nx, ny);
        ctx.stroke();
        ctx.setLineDash([]);

        // Target ring (pulsing) and the closest lattice point.
        const pulse = reduced ? 0 : Math.sin(t * 2.2);
        ctx.globalAlpha = 0.9;
        ctx.strokeStyle = vecB;
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.arc(target.x, target.y, 5.5 + 1.2 * pulse, 0, Math.PI * 2);
        ctx.stroke();
        ctx.globalAlpha = 0.18 + 0.08 * pulse;
        ctx.fillStyle = vecA;
        ctx.beginPath();
        ctx.arc(nx, ny, 11, 0, Math.PI * 2);
        ctx.fill();
        ctx.globalAlpha = 1;
        ctx.fillStyle = vecA;
        ctx.beginPath();
        ctx.arc(nx, ny, 3.6, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.globalAlpha = 1;
    };

    const stop = () => {
      if (raf) cancelAnimationFrame(raf);
      raf = 0;
    };
    const loop = (now: number) => {
      draw(now);
      raf = requestAnimationFrame(loop);
    };
    const sync = () => {
      stop();
      if (reduced || !visible || document.hidden) {
        draw(performance.now());
        return;
      }
      raf = requestAnimationFrame(loop);
    };

    const resize = () => {
      const rect = parent.getBoundingClientRect();
      width = Math.max(1, Math.round(rect.width));
      height = Math.max(1, Math.round(rect.height));
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const cap = maxPoints ?? (width < 640 ? 70 : 190);
      lattice = buildLattice(width, height, cap);
      target.ready = false;
      readColors();
      sync();
    };

    const onPointerMove = (e: PointerEvent) => {
      if (e.pointerType !== "mouse") return; // touch scrolling shouldn't drag the target around
      const rect = canvas.getBoundingClientRect();
      pointer = { x: e.clientX - rect.left, y: e.clientY - rect.top };
      if (reduced) draw(performance.now());
    };
    const onPointerLeave = () => {
      pointer = null;
      if (reduced) draw(performance.now());
    };

    readColors();
    resize();

    const ro = new ResizeObserver(resize);
    ro.observe(parent);
    const io = new IntersectionObserver(
      ([entry]) => {
        visible = entry.isIntersecting;
        sync();
      },
      { threshold: 0 },
    );
    io.observe(canvas);
    const onVisibility = () => sync();
    const onMotion = () => {
      reduced = reducedQuery.matches;
      sync();
    };
    // Theme changes flip the class on <html>; re-read the palette.
    const mo = new MutationObserver(() => {
      readColors();
      sync();
    });
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
    document.addEventListener("visibilitychange", onVisibility);
    reducedQuery.addEventListener("change", onMotion);
    if (interactive) {
      parent.addEventListener("pointermove", onPointerMove);
      parent.addEventListener("pointerleave", onPointerLeave);
    }

    return () => {
      stop();
      ro.disconnect();
      io.disconnect();
      mo.disconnect();
      document.removeEventListener("visibilitychange", onVisibility);
      reducedQuery.removeEventListener("change", onMotion);
      parent.removeEventListener("pointermove", onPointerMove);
      parent.removeEventListener("pointerleave", onPointerLeave);
    };
  }, [maxPoints, interactive]);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className={cn("pointer-events-none absolute inset-0 size-full", className)}
      style={{ maskImage: MASKS[fade], WebkitMaskImage: MASKS[fade] }}
    />
  );
}
