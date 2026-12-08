"use client";

import { motion } from "motion/react";
import { EASE } from "@/components/lz/motion";
import { coeffTone, glyphFromHex, hash32, toneColor } from "./fingerprint";

const BOX = { transformBox: "fill-box", transformOrigin: "center" } as const;

interface MotifBase {
  reduced: boolean;
  /** Playback speed; animation durations are divided by it. */
  speed: number;
}

interface CoeffGridProps extends MotifBase {
  w: number;
  h: number;
  cols: number;
  rows: number;
  seed: string;
  caption: string;
}

/** A grid of lattice coefficients that "settles" once: cells start faint and small, then lock in. */
export function CoeffGrid({ w, h, cols, rows, seed, caption, reduced, speed }: CoeffGridProps) {
  const s = hash32(seed);
  const gap = 3;
  const cw = (w - gap * (cols - 1)) / cols;
  const ch = (h - 22 - gap * (rows - 1)) / rows;
  const n = cols * rows;
  return (
    <g>
      {Array.from({ length: n }, (_, i) => {
        const c = i % cols;
        const r = Math.floor(i / cols);
        const t = coeffTone(s, i);
        return (
          <motion.rect
            key={i}
            x={c * (cw + gap)}
            y={r * (ch + gap)}
            width={cw}
            height={ch}
            rx={Math.min(cw, ch) * 0.3}
            style={{ ...BOX, fill: toneColor(t) }}
            initial={reduced ? false : { opacity: 0.12, scale: 0.35 }}
            animate={{ opacity: 0.35 + t * 0.6, scale: 1 }}
            transition={{ duration: 0.45 / speed, ease: EASE, delay: ((i / n) * 0.9 + (t * 0.2)) / speed }}
          />
        );
      })}
      <text x={0} y={h - 4} className="fill-muted-foreground font-mono" fontSize={11}>
        {caption}
      </text>
    </g>
  );
}

interface GlyphProps extends MotifBase {
  size: number;
  hex: string;
  /** Hex of a different glyph shown first, which then dissolves (the "lock-in"). */
  from?: string;
  /** `false` draws the ring in the danger colour (fingerprints differ). */
  ok?: boolean;
}

/** 5x5 fingerprint glyph. With `from`, a different glyph fades out while this one pops in. */
export function GlyphView({ size, hex, from, ok = true, reduced, speed }: GlyphProps) {
  const cell = size / 5;
  const draw = (h: string, opacity: number | number[], key: string, delay = 0, scaleIn = false) => {
    const g = glyphFromHex(h);
    return (
      <motion.g
        key={key}
        initial={reduced ? false : { opacity: scaleIn ? 0 : 1 }}
        animate={{ opacity }}
        transition={{ duration: 0.5 / speed, ease: EASE, delay: delay / speed }}
      >
        {g.cells.map((on, i) =>
          on ? (
            <rect
              key={i}
              x={(i % 5) * cell + 1}
              y={Math.floor(i / 5) * cell + 1}
              width={cell - 2}
              height={cell - 2}
              rx={cell * 0.28}
              style={{ fill: toneColor(g.tone) }}
            />
          ) : null,
        )}
      </motion.g>
    );
  };
  return (
    <g>
      <rect width={size} height={size} rx={size * 0.16} className="fill-background/60 stroke-border" />
      {from && !reduced ? draw(from, 0, "from", 0.5) : null}
      {draw(hex, 1, "to", from && !reduced ? 0.7 : 0, Boolean(from) && !reduced)}
      <motion.rect
        width={size}
        height={size}
        rx={size * 0.16}
        fill="none"
        className={ok ? "stroke-success" : "stroke-danger"}
        strokeWidth={2}
        initial={reduced ? false : { pathLength: 0, opacity: 0 }}
        animate={{ pathLength: 1, opacity: 1 }}
        transition={{ duration: 0.6 / speed, ease: EASE, delay: (from ? 1.1 : 0.2) / speed }}
      />
    </g>
  );
}

/** Eight bars that grow in sequence: the derived symmetric key (shape only, not its value). */
export function KeyBars({ w, h, reduced, speed }: MotifBase & { w: number; h: number }) {
  const n = 8;
  const bw = (w - 7 * 6) / n;
  return (
    <g>
      {Array.from({ length: n }, (_, i) => {
        const bh = h * (0.45 + coeffTone(7, i) * 0.55);
        return (
          <motion.rect
            key={i}
            x={i * (bw + 6)}
            y={h - bh}
            width={bw}
            height={bh}
            rx={bw / 2.4}
            style={{ ...BOX, transformOrigin: "bottom", fill: toneColor(i / (n - 1)) }}
            initial={reduced ? false : { scaleY: 0, opacity: 0.2 }}
            animate={{ scaleY: 1, opacity: 1 }}
            transition={{ duration: 0.5 / speed, ease: EASE, delay: (0.2 + i * 0.07) / speed }}
          />
        );
      })}
    </g>
  );
}

interface BlocksProps extends MotifBase {
  w: number;
  /** `encrypt`: readable text turns into blocks. `decrypt`: blocks turn into text and a tag check appears. */
  mode: "encrypt" | "decrypt";
  text: string;
}

/** Plaintext and ciphertext blocks. The scrambled look is decorative; real bytes are in the readouts. */
export function CipherBlocks({ w, mode, text, reduced, speed }: BlocksProps) {
  const n = 6;
  const bw = (w - (n - 1) * 5) / n;
  const shown = text.length > 18 ? `${text.slice(0, 17)}…` : text;
  const blocks = Array.from({ length: n }, (_, i) => i);
  const enc = mode === "encrypt";
  return (
    <g>
      <motion.text
        x={0}
        y={20}
        fontSize={13}
        className="fill-foreground font-mono"
        initial={reduced ? false : { opacity: enc ? 1 : 0 }}
        animate={{ opacity: enc ? 0.35 : 1 }}
        transition={{ duration: 0.4 / speed, delay: (enc ? 0.2 : 0.9) / speed }}
      >
        {shown}
      </motion.text>
      {blocks.map((i) => (
        <motion.rect
          key={i}
          x={i * (bw + 5)}
          y={36}
          width={bw}
          height={30}
          rx={9}
          style={{ ...BOX, fill: toneColor(coeffTone(3, i)) }}
          initial={reduced ? false : { opacity: enc ? 0 : 0.9, scale: enc ? 0.6 : 1 }}
          animate={{ opacity: enc ? 0.9 : 0.15, scale: 1 }}
          transition={{ duration: 0.4 / speed, ease: EASE, delay: ((enc ? 0.3 : 0.5) + i * 0.06) / speed }}
        />
      ))}
      <text x={0} y={86} fontSize={11} className="fill-muted-foreground font-mono">
        {enc ? "AES-256-GCM → ciphertext + 16 B tag" : "tag check, then decrypt"}
      </text>
      {!enc ? (
        <motion.g
          initial={reduced ? false : { opacity: 0, scale: 0.5 }}
          animate={{ opacity: 1, scale: 1 }}
          style={BOX}
          transition={{ duration: 0.4 / speed, ease: EASE, delay: 0.5 / speed }}
        >
          <circle cx={w - 14} cy={11} r={11} className="fill-success/15 stroke-success" />
          <motion.path
            d={`M${w - 19} 11 l4 4 l8 -8`}
            fill="none"
            className="stroke-success"
            strokeWidth={2.2}
            strokeLinecap="round"
            strokeLinejoin="round"
            initial={reduced ? false : { pathLength: 0 }}
            animate={{ pathLength: 1 }}
            transition={{ duration: 0.35 / speed, delay: 0.8 / speed }}
          />
        </motion.g>
      ) : null}
    </g>
  );
}
