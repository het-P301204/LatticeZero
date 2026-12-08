"use client";

import { AnimatePresence, motion } from "motion/react";
import { Eye, FileText, Fingerprint, Globe, KeyRound, Lock, type LucideIcon } from "lucide-react";
import { useId, type ReactNode } from "react";
import { EASE } from "@/components/lz/motion";
import { formatBytes } from "@/lib/format";
import { cn } from "@/lib/utils";
import { CipherBlocks, CoeffGrid, GlyphView, KeyBars } from "./Motifs";
import { ILLUSTRATIVE_OVERHEAD, KEM_STEPS, inventoryAt, packetAt, packetWidth, type Chip } from "./kem-model";
import type { RealRun } from "./real-kem";

interface KemStageProps {
  /** 0-based step index. */
  step: number;
  speed: number;
  reduced: boolean;
  /** Stack Alice above Bob (narrow screens). */
  vertical: boolean;
  message: string;
  /** Present when real values are bound into the picture. */
  real: RealRun | null;
}

const ILLUSTRATION_FP = "3f9a1c7e5b20d486";
const SCRAMBLE = { alice: "c0ffee11deadbeef", bob: "0badf00d12345678" } as const;

const CHIP_STYLE: Record<Chip["tone"], { box: string; icon: LucideIcon }> = {
  public: { box: "fill-accent/10 stroke-accent/50", icon: Globe },
  secret: { box: "fill-primary/15 stroke-primary/60", icon: Lock },
  shared: { box: "fill-success/10 stroke-success/60", icon: Fingerprint },
  key: { box: "fill-primary/10 stroke-primary/40", icon: KeyRound },
  data: { box: "fill-surface stroke-border", icon: FileText },
};

interface Rect {
  x: number;
  y: number;
  w: number;
  h: number;
}

function layoutFor(vertical: boolean) {
  if (vertical) {
    const card = (y: number): Rect => ({ x: 8, y, w: 404, h: 250 });
    const a = card(8);
    const b = card(398);
    return {
      W: 420,
      H: 656,
      a,
      b,
      bench: (c: Rect): Rect => ({ x: c.x + 14, y: c.y + 66, w: 186, h: 150 }),
      chips: (c: Rect): Rect => ({ x: c.x + 212, y: c.y + 66, w: 182, h: 170 }),
      chan: { x1: 210, y1: 262, x2: 210, y2: 394 },
      eve: { x: 244, y: 328, w: 164 },
    };
  }
  const card = (x: number): Rect => ({ x, y: 16, w: 288, h: 438 });
  return {
    W: 960,
    H: 470,
    a: card(16),
    b: card(656),
    bench: (c: Rect): Rect => ({ x: c.x + 16, y: c.y + 78, w: 256, h: 140 }),
    chips: (c: Rect): Rect => ({ x: c.x + 16, y: c.y + 238, w: 256, h: 190 }),
    chan: { x1: 322, y1: 200, x2: 638, y2: 200 },
    eve: { x: 392, y: 296, w: 176 },
  };
}

export function KemStage({ step, speed, reduced, vertical, message, real }: KemStageProps) {
  const uid = useId().replace(/[^a-zA-Z0-9]/g, "");
  const L = layoutFor(vertical);
  const def = KEM_STEPS[step];
  const inv = inventoryAt(step);

  const fpAlice = real?.decaps.secretFingerprint ?? ILLUSTRATION_FP;
  const fpBob = real?.encaps.secretFingerprint ?? ILLUSTRATION_FP;
  const match = real ? real.secretsMatch : true;
  const pkBytes = real?.keygen.publicKeyBytes;
  const ctBytes = real?.encaps.ciphertextBytes;
  const msgBytes = new TextEncoder().encode(message).length;
  const pkgBytes = real?.encrypt.packageBytes ?? msgBytes + ILLUSTRATIVE_OVERHEAD;
  const packet = packetAt(step, pkgBytes);
  if (packet && packet.label === "ek" && pkBytes) packet.bytes = pkBytes;
  if (packet && packet.label === "c" && ctBytes) packet.bytes = ctBytes;

  const chipsFor = (who: "alice" | "bob"): Chip[] =>
    inv[who].map((c) => {
      const next = { ...c };
      if (real) {
        if (c.id === "ek") {
          next.bytes = real.keygen.publicKeyBytes;
          next.label = `Public key · ${real.keygen.fingerprint.slice(0, 6)}`;
        }
        if (c.id === "dk") next.bytes = real.keygen.privateKeyBytes;
        if (c.id === "c") next.bytes = real.encaps.ciphertextBytes;
        if (c.id === "K") next.label = `Secret K · ${(who === "alice" ? fpAlice : fpBob).slice(0, 6)}`;
      }
      return next;
    });

  const bench = (who: "alice" | "bob", r: Rect): ReactNode => {
    const common = { reduced, speed };
    const seed = who === "alice" ? fpAlice : fpBob;
    const idle = (
      <text x={0} y={r.h / 2} fontSize={12} className="fill-muted-foreground/70">
        Waiting
      </text>
    );
    const k = `${step}-${who}`;
    if (step === 0 && who === "alice")
      return <CoeffGrid key={k} {...common} w={r.w} h={r.h} cols={12} rows={5} seed="alice-keygen" caption="t = A·s + e   (public)   s   (private)" />;
    if (step === 2 && who === "bob")
      return <CoeffGrid key={k} {...common} w={r.w} h={r.h} cols={12} rows={5} seed="bob-encaps" caption="m + ek  →  K and c" />;
    if (step === 4 && who === "alice")
      return <CoeffGrid key={k} {...common} w={r.w} h={r.h} cols={12} rows={5} seed="alice-decaps" caption="c + dk  →  m  →  K" />;
    if (step === 5) {
      const size = Math.min(92, r.h - 40);
      return (
        <g key={k}>
          <g transform={`translate(${(r.w - size) / 2} 0)`}>
            <GlyphView {...common} size={size} hex={seed} from={SCRAMBLE[who]} ok={match} />
          </g>
          <text x={r.w / 2} y={size + 22} textAnchor="middle" fontSize={11} className="fill-muted-foreground font-mono">
            {real ? `fp ${seed}` : "fingerprint of K"}
          </text>
        </g>
      );
    }
    if (step === 6) {
      const size = 56;
      return (
        <g key={k}>
          <GlyphView {...common} size={size} hex={seed} ok={match} />
          <path d={`M${size + 8} ${size / 2} h18 m-6 -5 l6 5 l-6 5`} fill="none" className="stroke-muted-foreground" strokeWidth={1.6} strokeLinecap="round" strokeLinejoin="round" />
          <g transform={`translate(${size + 36} 0)`}>
            <KeyBars {...common} w={r.w - size - 36} h={size} />
          </g>
          <text x={0} y={size + 24} fontSize={11} className="fill-muted-foreground font-mono">
            HKDF-SHA-384 → AES-256 key
          </text>
        </g>
      );
    }
    if (step === 7 && who === "bob") return <CipherBlocks key={k} {...common} w={r.w} mode="encrypt" text={message} />;
    if (step === 8 && who === "alice") return <CipherBlocks key={k} {...common} w={r.w} mode="decrypt" text={message} />;
    return idle;
  };

  const card = (who: "alice" | "bob", c: Rect) => {
    const active = def.actor === who || def.actor === "both";
    const b = L.bench(c);
    const ch = L.chips(c);
    const chips = chipsFor(who);
    return (
      <g>
        <rect x={c.x} y={c.y} width={c.w} height={c.h} rx={24} className={cn("transition-colors duration-300", active ? "fill-surface-2 stroke-primary" : "fill-surface stroke-border")} strokeWidth={active ? 2 : 1} />
        <circle cx={c.x + 38} cy={c.y + 38} r={18} fill={`url(#${uid}g)`} />
        <text x={c.x + 38} y={c.y + 43} textAnchor="middle" fontSize={15} fontWeight={600} fill="white">
          {who === "alice" ? "A" : "B"}
        </text>
        <text x={c.x + 66} y={c.y + 34} fontSize={16} fontWeight={600} className="fill-foreground">
          {who === "alice" ? "Alice" : "Bob"}
        </text>
        <text x={c.x + 66} y={c.y + 52} fontSize={12} className="fill-muted-foreground">
          {who === "alice" ? "Recipient · holds the private key" : "Sender · encrypts to Alice"}
        </text>
        <g transform={`translate(${b.x} ${b.y})`}>{bench(who, b)}</g>
        <AnimatePresence initial={false}>
          {chips.map((chip, i) => {
            const s = CHIP_STYLE[chip.tone];
            const Icon = s.icon;
            const y = ch.y + i * 36;
            return (
              <motion.g
                key={chip.id}
                initial={reduced ? false : { opacity: 0, x: -10, y }}
                animate={{ opacity: 1, x: 0, y }}
                exit={{ opacity: 0, transition: { duration: 0.12 } }}
                transition={{ duration: 0.3 / speed, ease: EASE, delay: reduced ? 0 : 0.5 / speed }}
              >
                <rect x={ch.x} width={ch.w} height={30} rx={12} className={s.box} />
                <Icon x={ch.x + 9} y={8} size={14} className="stroke-foreground/75" aria-hidden />
                <text x={ch.x + 30} y={19.5} fontSize={12} className="fill-foreground">
                  {chip.label}
                </text>
                {chip.bytes ? (
                  <text x={ch.x + ch.w - 10} y={19.5} fontSize={10.5} textAnchor="end" className="fill-muted-foreground font-mono">
                    {formatBytes(chip.bytes)}
                  </text>
                ) : null}
              </motion.g>
            );
          })}
        </AnimatePresence>
      </g>
    );
  };

  // Packet geometry.
  const { x1, y1, x2, y2 } = L.chan;
  const pw = packet ? packetWidth(packet.bytes) : 0;
  const ph = 30;
  let sx = 0;
  let sy = 0;
  let ex = 0;
  let ey = 0;
  if (packet) {
    const forward = packet.from === "alice";
    if (!vertical) {
      sx = forward ? x1 : x2 - pw;
      ex = forward ? x2 - pw : x1;
      sy = ey = y1 - ph / 2;
    } else {
      sx = ex = x1 - pw / 2;
      sy = forward ? y1 : y2 - ph;
      ey = forward ? y2 - ph : y1;
    }
  }
  const dur = 1.3 / speed;

  return (
    <svg viewBox={`0 0 ${L.W} ${L.H}`} role="img" aria-label={`Step ${step + 1} of ${KEM_STEPS.length}: ${def.title}. ${def.alt}`} className="h-auto w-full">
      <title>{`ML-KEM walkthrough, step ${step + 1}: ${def.title}`}</title>
      <defs>
        <linearGradient id={`${uid}g`} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" style={{ stopColor: "var(--primary)" }} />
          <stop offset="1" style={{ stopColor: "var(--accent)" }} />
        </linearGradient>
      </defs>

      {card("alice", L.a)}
      {card("bob", L.b)}

      {/* Channel */}
      <line x1={x1} y1={y1} x2={x2} y2={y2} className="stroke-border" strokeWidth={2} strokeDasharray="2 7" strokeLinecap="round" />
      {packet ? (
        <motion.line
          key={`line-${step}`}
          x1={packet.from === "alice" ? x1 : x2}
          y1={packet.from === "alice" ? y1 : y2}
          x2={packet.from === "alice" ? x2 : x1}
          y2={packet.from === "alice" ? y2 : y1}
          style={{ stroke: `url(#${uid}g)` }}
          strokeWidth={2.5}
          strokeLinecap="round"
          initial={reduced ? false : { pathLength: 0 }}
          animate={{ pathLength: 1 }}
          transition={{ duration: dur, ease: EASE, delay: 0.2 / speed }}
        />
      ) : null}

      {packet && !reduced ? (
        <motion.g
          key={`packet-${step}`}
          initial={{ x: sx, y: sy, opacity: 0 }}
          animate={{ x: ex, y: ey, opacity: 1 }}
          transition={{
            x: { duration: dur, ease: EASE, delay: 0.2 / speed },
            y: { duration: dur, ease: EASE, delay: 0.2 / speed },
            opacity: { duration: 0.2 / speed },
          }}
        >
          <rect width={pw} height={ph} rx={14} fill={`url(#${uid}g)`} />
          <text x={pw / 2} y={19.5} textAnchor="middle" fontSize={12} fontWeight={600} fill="white" className="font-mono">
            {packet.label} · {formatBytes(packet.bytes)}
          </text>
        </motion.g>
      ) : null}

      {/* Scale bar so packet width reads as bytes */}
      <g transform={`translate(${vertical ? 246 : 430} ${vertical ? 290 : 262})`}>
        <line x1={0} y1={0} x2={102.4} y2={0} className="stroke-muted-foreground" strokeWidth={2} strokeLinecap="round" />
        <text x={0} y={15} fontSize={10.5} className="fill-muted-foreground font-mono">
          1 KiB · width ∝ bytes
        </text>
      </g>

      {/* Eve */}
      <g>
        <circle cx={L.eve.x - (vertical ? 20 : 30)} cy={L.eve.y + 12} r={15} className="fill-surface-2 stroke-border" />
        <Eye x={L.eve.x - (vertical ? 20 : 30) - 8} y={L.eve.y + 4} size={16} className="stroke-muted-foreground" aria-hidden />
        <foreignObject x={L.eve.x} y={L.eve.y - 6} width={L.eve.w} height={64}>
          <div className="text-[11.5px] leading-snug text-muted-foreground">
            <span className="font-medium text-foreground">Eavesdropper. </span>
            {def.eve}
          </div>
        </foreignObject>
      </g>
    </svg>
  );
}
