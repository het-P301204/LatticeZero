"use client";

import { useState } from "react";
import { useReduced } from "@/components/lz/motion";
import { cn } from "@/lib/utils";
import { GlyphView, KeyBars } from "../Motifs";
import { GuidedModule, type GuidedStep } from "../GuidedModule";
import { Arrow, Tile } from "../visuals";

type Method = "exchange" | "kem";

const METHODS: { id: Method; label: string }[] = [
  { id: "exchange", label: "Key exchange (X25519)" },
  { id: "kem", label: "KEM (ML-KEM-768)" },
];

function Glyphs({ reduced }: { reduced: boolean }) {
  return (
    <svg viewBox="0 0 360 150" role="img" aria-label="Alice and Bob each show a fingerprint glyph. The two glyphs are identical." className="mx-auto h-auto w-full max-w-md">
      <g transform="translate(40 20)">
        <GlyphView size={100} hex="3f9a1c7e5b20d486" from="c0ffee11deadbeef" reduced={reduced} speed={1} />
      </g>
      <g transform="translate(220 20)">
        <GlyphView size={100} hex="3f9a1c7e5b20d486" from="0badf00d12345678" reduced={reduced} speed={1} />
      </g>
      <text x={90} y={142} textAnchor="middle" fontSize={12} className="fill-muted-foreground">
        Alice
      </text>
      <text x={270} y={142} textAnchor="middle" fontSize={12} className="fill-muted-foreground">
        Bob
      </text>
      <text x={180} y={74} textAnchor="middle" fontSize={22} className="fill-success">
        =
      </text>
    </svg>
  );
}

export function SharedSecretModule() {
  const reduced = useReduced();
  const [method, setMethod] = useState<Method>("kem");
  const kem = method === "kem";

  const steps: GuidedStep[] = [
    {
      id: "agree",
      title: "Two ways to agree on a secret",
      body: kem ? (
        <>
          <p>
            In a KEM, Alice publishes a public key. Bob encapsulates against it: that produces a shared secret for him and a ciphertext he sends back. Alice
            decapsulates the ciphertext with her private key and gets the same secret. Only one side contributes randomness to the secret.
          </p>
          <p>ML-KEM is standardised in FIPS 203.</p>
        </>
      ) : (
        <>
          <p>
            In a Diffie–Hellman style key exchange, both sides generate a key pair, swap public values, and each combines their own private key with the
            other’s public value. Both contribute to the secret.
          </p>
          <p>X25519 (RFC 7748) is the common elliptic-curve version. It is quantum-vulnerable because Shor’s algorithm solves the discrete logarithm problem.</p>
        </>
      ),
      visual: kem ? (
        <div className="flex flex-wrap items-center justify-center gap-4">
          <Tile title="Alice" tone="primary" sub="Generates a key pair, keeps dk." />
          <div className="flex flex-col gap-3">
            <Arrow dir="right" label="public key ek" delay={0.2} />
            <Arrow dir="left" label="KEM ciphertext c" delay={0.7} />
          </div>
          <Tile title="Bob" tone="accent" sub="Encapsulates: gets K and c." delay={0.3} />
        </div>
      ) : (
        <div className="flex flex-wrap items-center justify-center gap-4">
          <Tile title="Alice" tone="primary" sub="Key pair (a, A). Keeps a." />
          <Arrow dir="both" label="public values A and B" delay={0.2} />
          <Tile title="Bob" tone="accent" sub="Key pair (b, B). Keeps b." delay={0.3} />
        </div>
      ),
    },
    {
      id: "same",
      title: "Same secret on both sides",
      body: (
        <>
          <p>
            Whichever method is used, the goal is identical: both parties hold the same secret and an eavesdropper who saw every message does not. The secret
            itself never crosses the channel.
          </p>
          <p>To check agreement without exposing the secret, compare a fingerprint of it. Equal glyphs here stand for equal fingerprints.</p>
        </>
      ),
      visual: <Glyphs reduced={reduced} />,
    },
    {
      id: "derive",
      title: "From shared secret to keys",
      body: (
        <>
          <p>
            A raw shared secret is not used directly as an encryption key. A key derivation function such as HKDF stretches and separates it into purpose-specific
            keys, mixing in a salt and a context label.
          </p>
          <p>That derived key then drives a symmetric cipher such as AES-256-GCM, which does the bulk encryption.</p>
        </>
      ),
      visual: (
        <svg viewBox="0 0 360 80" role="img" aria-label="A shared secret goes through HKDF and becomes a row of key bars." className="mx-auto h-auto w-full max-w-md">
          <GlyphView size={56} hex="3f9a1c7e5b20d486" reduced={reduced} speed={1} />
          <text x={92} y={32} fontSize={12} className="fill-muted-foreground font-mono">
            HKDF →
          </text>
          <g transform="translate(150 8)">
            <KeyBars w={200} h={56} reduced={reduced} speed={1} />
          </g>
        </svg>
      ),
    },
  ];

  return (
    <GuidedModule
      key={method}
      title="Shared-secret establishment"
      description="Two parties, one open channel, one secret. Compare how a key exchange and a KEM get there."
      steps={steps}
      controls={
        <div role="group" aria-label="Method" className="inline-flex rounded-xl bg-muted p-1">
          {METHODS.map((m) => (
            <button
              key={m.id}
              type="button"
              aria-pressed={method === m.id}
              onClick={() => setMethod(m.id)}
              className={cn(
                "min-h-9 rounded-lg px-3 text-sm font-medium transition-colors outline-none focus-visible:ring-3 focus-visible:ring-ring/50",
                method === m.id ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground",
              )}
            >
              {m.label}
            </button>
          ))}
        </div>
      }
    />
  );
}
