"use client";

import { motion } from "motion/react";
import { FileBadge, ShieldCheck, ShieldOff } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { EASE, useReduced } from "@/components/lz/motion";
import { StatusPill } from "@/components/lz/badges";
import { formatBytes } from "@/lib/format";
import { cn } from "@/lib/utils";
import { GuidedModule, type GuidedStep } from "../GuidedModule";
import { Tile } from "../visuals";

/** Sizes of the X25519MLKEM768 key shares (draft-ietf-tls-ecdhe-mlkem; FIPS 203, RFC 7748). */
const SHARES = {
  client: [
    { label: "ML-KEM-768 encapsulation key", bytes: 1184, tone: "bg-primary" },
    { label: "X25519 public value", bytes: 32, tone: "bg-accent" },
  ],
  server: [
    { label: "ML-KEM-768 ciphertext", bytes: 1088, tone: "bg-primary" },
    { label: "X25519 public value", bytes: 32, tone: "bg-accent" },
  ],
} as const;

function ShareBar({ parts, title }: { parts: readonly { label: string; bytes: number; tone: string }[]; title: string }) {
  const reduce = useReduced();
  const total = parts.reduce((s, p) => s + p.bytes, 0);
  return (
    <div>
      <div className="mb-1 flex items-baseline justify-between text-sm">
        <span className="font-medium">{title}</span>
        <span className="font-mono text-xs tabular text-muted-foreground">{formatBytes(total)}</span>
      </div>
      <div className="flex h-8 gap-1">
        {parts.map((p, i) => (
          <motion.div
            key={p.label}
            className={cn("min-w-3 origin-left rounded-lg", p.tone)}
            style={{ flexGrow: p.bytes }}
            initial={reduce ? false : { scaleX: 0 }}
            animate={{ scaleX: 1 }}
            transition={{ duration: 0.5, ease: EASE, delay: i * 0.2 }}
            title={`${p.label}: ${formatBytes(p.bytes)}`}
          />
        ))}
      </div>
      <ul className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
        {parts.map((p) => (
          <li key={p.label} className="flex items-center gap-1.5">
            <span className={cn("size-2.5 rounded-full", p.tone)} aria-hidden />
            {p.label} · {formatBytes(p.bytes)}
          </li>
        ))}
      </ul>
    </div>
  );
}

type Broken = "none" | "x25519" | "mlkem";

function CombineVisual() {
  const [broken, setBroken] = useState<Broken>("none");
  const safe = broken === "none" ? "Both parts hold." : broken === "x25519" ? "The ML-KEM part still protects the combined secret." : "The X25519 part still protects the combined secret.";
  const options: { id: Broken; label: string }[] = [
    { id: "none", label: "Nothing broken" },
    { id: "x25519", label: "X25519 broken (CRQC)" },
    { id: "mlkem", label: "ML-KEM broken (hypothetical flaw)" },
  ];
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-center gap-3">
        <Tile title="ML-KEM-768 secret" sub="32 B" tone={broken === "mlkem" ? "danger" : "primary"} />
        <span aria-hidden className="font-mono text-lg">‖</span>
        <Tile title="X25519 secret" sub="32 B" tone={broken === "x25519" ? "danger" : "accent"} delay={0.1} />
        <span aria-hidden className="font-mono text-lg">→</span>
        <Tile title="Combined: 64 B into the TLS 1.3 key schedule" sub="Concatenated, then HKDF" tone="success" delay={0.2} />
      </div>
      <div role="group" aria-label="Simulate a break" className="flex flex-wrap justify-center gap-2">
        {options.map((o) => (
          <button
            key={o.id}
            type="button"
            aria-pressed={broken === o.id}
            onClick={() => setBroken(o.id)}
            className={cn(
              "min-h-9 rounded-full border px-3.5 text-sm outline-none transition-colors focus-visible:ring-3 focus-visible:ring-ring/50",
              broken === o.id ? "border-primary bg-primary/12 text-primary-text" : "border-border text-muted-foreground hover:text-foreground",
            )}
          >
            {o.label}
          </button>
        ))}
      </div>
      <p className="flex items-center justify-center gap-2 text-sm" aria-live="polite">
        {broken === "none" ? <ShieldCheck className="size-4 text-success" aria-hidden /> : <ShieldOff className="size-4 text-warning" aria-hidden />}
        {safe}
      </p>
    </div>
  );
}

const STEPS: GuidedStep[] = [
  {
    id: "client",
    title: "ClientHello: two key shares in one",
    body: (
      <>
        <p>
          With the X25519MLKEM768 group, the client sends a single key share that is two public values joined together: an ML-KEM-768 encapsulation key and an
          X25519 public value. The classical half costs only 32 bytes; the post-quantum half dominates the size.
        </p>
        <p>The bigger ClientHello is a real cost of hybrid TLS, and one the lab’s measurements show.</p>
      </>
    ),
    visual: <ShareBar title="Client key share" parts={SHARES.client} />,
  },
  {
    id: "server",
    title: "ServerHello: encapsulate and answer",
    body: (
      <p>
        The server encapsulates against the ML-KEM key (producing a ciphertext and a secret) and does its X25519 step. Its key share is the ML-KEM ciphertext joined
        with its X25519 public value. In this group, the ML-KEM element comes first in both directions.
      </p>
    ),
    visual: <ShareBar title="Server key share" parts={SHARES.server} />,
  },
  {
    id: "combine",
    title: "Two secrets become one",
    body: (
      <>
        <p>
          Each side now has two shared secrets, one from ML-KEM and one from X25519. They are concatenated and fed into the TLS 1.3 key schedule. An attacker
          has to break both to recover the session keys.
        </p>
        <p>This is the point of hybrid: if either component turns out to be weak, the other still protects the session. Try each case below.</p>
      </>
    ),
    visual: <CombineVisual />,
  },
  {
    id: "auth",
    title: "Authentication is a separate track",
    body: (
      <>
        <p>
          The key exchange protects confidentiality of the session. Who the server is gets decided by its certificate and the signature on the handshake
          (CertificateVerify). Today those are almost always RSA or ECDSA, which are quantum-vulnerable.
        </p>
        <p>
          A hybrid key exchange does not make authentication post-quantum. Quantum-safe certificates, for example ML-DSA, are a separate and slower-moving
          migration. See the{" "}
          <Link href="/lab/tls" className="text-primary-text underline underline-offset-2">
            Hybrid TLS lab
          </Link>{" "}
          to observe both on a real handshake.
        </p>
      </>
    ),
    visual: (
      <div className="space-y-3">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <Tile icon={ShieldCheck} tone="success" title="Track 1: key exchange" sub="X25519MLKEM768: hybrid, protects against record-now-decrypt-later." />
          <Tile icon={FileBadge} tone="warning" title="Track 2: authentication" sub="Certificate and CertificateVerify: ECDSA or RSA today, not post-quantum." delay={0.15} />
        </div>
        <div className="flex flex-wrap justify-center gap-2">
          <StatusPill tone="success">Confidentiality: hybrid</StatusPill>
          <StatusPill tone="warning">Authentication: classical</StatusPill>
        </div>
      </div>
    ),
  },
];

export function HybridTlsModule() {
  return (
    <GuidedModule
      title="Hybrid TLS"
      description="X25519 and ML-KEM-768 key shares travel together. Certificate authentication runs on its own track."
      steps={STEPS}
    />
  );
}
