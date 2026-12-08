"use client";

import { ArrowLeftRight, Calculator, KeyRound, Lock, Unlock } from "lucide-react";
import Link from "next/link";
import { GuidedModule, type GuidedStep } from "../GuidedModule";
import { Appear, Arrow, Meter, Tile } from "../visuals";

const COMMON = "var(--muted-foreground)";
const mix = (a: string, pct: number, b: string) => `color-mix(in oklab, ${a} ${pct}%, ${b})`;
const VIOLET = mix("var(--primary)", 100, "transparent");
const ALICE_MIX = mix("var(--primary)", 55, COMMON);
const BOB_MIX = mix("var(--accent)", 55, COMMON);
const FINAL = mix(mix("var(--primary)", 50, "var(--accent)"), 70, COMMON);

function Swatch({ color, label, delay }: { color: string; label: string; delay: number }) {
  return (
    <Appear delay={delay} className="flex flex-col items-center gap-1.5">
      <span className="size-12 rounded-full border border-border/60" style={{ background: color }} />
      <span className="max-w-24 text-center text-xs text-muted-foreground">{label}</span>
    </Appear>
  );
}

const STEPS: GuidedStep[] = [
  {
    id: "idea",
    title: "The public-key idea",
    body: (
      <>
        <p>
          Public-key cryptography splits a key into two halves. Alice publishes the public half and keeps the private half. Anyone can use the public half to
          send her something only she can open, without ever meeting her first.
        </p>
        <p>
          RSA does this directly. Elliptic-curve Diffie–Hellman (ECDH, including X25519) does it by letting two parties compute the same secret from public
          values.
        </p>
      </>
    ),
    visual: (
      <div className="flex flex-wrap items-center justify-center gap-4">
        <Tile icon={KeyRound} tone="primary" title="Alice" sub="Keeps the private key. Publishes the public key." />
        <Arrow dir="right" label="public key, open to all" delay={0.2} />
        <Tile icon={Lock} tone="accent" title="Bob" sub="Uses Alice's public key to protect something for her." delay={0.35} />
      </div>
    ),
  },
  {
    id: "mix",
    title: "Key exchange as paint mixing",
    body: (
      <>
        <p>
          The classic analogy for Diffie–Hellman: mixing paint is easy, un-mixing it is not. Each side mixes a secret colour into a common colour and swaps
          the result in public, then adds their own secret again. Both end with the same final colour; an observer holding only the mixes cannot separate
          it.
        </p>
        <p>This is an analogy. Real ECDH multiplies points on an elliptic curve, but the shape of the argument is the same.</p>
      </>
    ),
    visual: (
      <div className="space-y-5">
        <div className="flex flex-wrap items-end justify-center gap-6">
          <Swatch color={COMMON} label="Common colour (public)" delay={0} />
          <Swatch color={VIOLET} label="Alice's secret" delay={0.15} />
          <Swatch color={ALICE_MIX} label="Alice's mix (sent in public)" delay={0.3} />
          <Swatch color={BOB_MIX} label="Bob's mix (sent in public)" delay={0.45} />
          <Swatch color={`color-mix(in oklab, var(--accent) 100%, transparent)`} label="Bob's secret" delay={0.6} />
        </div>
        <div className="flex items-center justify-center gap-3 text-xs text-muted-foreground">
          <ArrowLeftRight className="size-4" aria-hidden /> each adds their own secret to the other’s mix
        </div>
        <div className="flex justify-center gap-10">
          <Swatch color={FINAL} label="Alice's result" delay={0.8} />
          <Swatch color={FINAL} label="Bob's result (identical)" delay={0.9} />
        </div>
      </div>
    ),
  },
  {
    id: "hard",
    title: "What keeps it safe today",
    body: (
      <>
        <p>
          Each classical scheme relies on a problem that is easy in one direction and, for classical computers, infeasible in the other. RSA relies on
          factoring a large number N = p·q. ECDH and X25519 rely on the elliptic-curve discrete logarithm problem.
        </p>
        <p>No classical algorithm is known to solve either at the sizes in use. That is a statement about known algorithms, not a proof of hardness.</p>
      </>
    ),
    visual: (
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <Tile icon={Calculator} tone="primary" title="RSA: factoring" sub="Multiplying two large primes is quick. Recovering them from the product is believed infeasible on classical machines." />
        <Tile icon={Calculator} tone="accent" title="ECDH and X25519: discrete log" sub="Computing k·G on a curve is quick. Recovering k from k·G is believed infeasible on classical machines." delay={0.12} />
        <div className="flex items-center justify-center gap-3 sm:col-span-2">
          <Unlock className="size-4 text-success" aria-hidden />
          <Arrow dir="right" label="easy" delay={0.3} />
          <Arrow dir="left" label="believed hard (classically)" delay={0.5} />
        </div>
      </div>
    ),
  },
  {
    id: "shor",
    title: "Why Shor's algorithm matters",
    body: (
      <>
        <p>
          Shor’s algorithm solves both factoring and discrete logarithms in polynomial time on a quantum computer. A machine large and reliable enough to run it
          at cryptographic sizes is called a cryptographically relevant quantum computer (CRQC). RSA, finite-field DH and elliptic-curve schemes would all fall
          to one.
        </p>
        <p>
          No such machine is known to exist today, and this page makes no prediction about when one might. The risk is that data recorded now could be
          decrypted later. Try the{" "}
          <Link href="/research/threats" className="text-primary-text underline underline-offset-2">
            quantum threat simulator
          </Link>{" "}
          to reason about that with your own assumptions.
        </p>
      </>
    ),
    visual: (
      <div className="space-y-5">
        <Meter label="Best known classical attack on RSA-2048 or ECC" value={0.95} tone="danger" valueText="super-polynomial: infeasible" />
        <Meter label="Shor's algorithm on a CRQC" value={0.2} tone="warning" delay={0.25} valueText="polynomial" />
        <p className="text-xs text-muted-foreground">Qualitative comparison of growth rates. Not to scale and not a time estimate.</p>
      </div>
    ),
  },
];

export function ClassicalModule() {
  return (
    <GuidedModule
      title="Classical public-key encryption"
      description="How RSA and Diffie–Hellman style schemes work, and why Shor's algorithm changes the picture."
      steps={STEPS}
    />
  );
}
