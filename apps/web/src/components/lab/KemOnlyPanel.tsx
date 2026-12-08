"use client";

import { AnimatePresence, motion } from "motion/react";
import { ArrowDownToLine, Check, KeyRound, Lock, Unlock, X } from "lucide-react";
import { useId, useState } from "react";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { CryptoBlock } from "@/components/lz/CryptoBlock";
import { ExplainPanel } from "@/components/lz/ExplainPanel";
import { Inset } from "@/components/lz/Panel";
import { TraceList, TraceStep } from "@/components/lz/Trace";
import { SPRING, useReduced } from "@/components/lz/motion";
import { api } from "@/lib/api/client";
import type { KemDecapsulateResponse, KemEncapsulateResponse } from "@/lib/api/types";
import { cn } from "@/lib/utils";
import { ErrorNote } from "./errors";
import { flipByte } from "./http";
import { RunButton, StepPanel, useRunner } from "./ui";

function FingerprintCell({ label, value }: { label: string; value: string | null }) {
  return (
    <div className="min-w-0 rounded-2xl border border-border/60 bg-surface-2 p-3.5">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className="mt-1 min-h-6 font-mono text-sm break-all tabular">{value ?? <span className="text-muted-foreground">not run yet</span>}</p>
    </div>
  );
}

/** Animated comparison of the two secret fingerprints: line draws, then a check pops or an x shakes. */
export function MatchIndicator({ sender, recipient }: { sender: string | null; recipient: string | null }) {
  const reduce = useReduced();
  const both = Boolean(sender && recipient);
  const match = both && sender === recipient;
  const tone = !both ? "text-muted-foreground" : match ? "text-success" : "text-danger";
  const state = !both ? "idle" : match ? "match" : "differ";

  return (
    <div className="space-y-3" aria-live="polite">
      <div className="grid grid-cols-1 items-center gap-3 sm:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)]">
        <FingerprintCell label="Sender side: encapsulate" value={sender} />
        <div className={cn("relative mx-auto grid h-11 w-full place-items-center sm:w-28", tone)}>
          <svg aria-hidden viewBox="0 0 112 8" className="absolute inset-x-0 top-1/2 hidden w-full -translate-y-1/2 sm:block">
            <motion.line
              x1="6"
              y1="4"
              x2="106"
              y2="4"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              initial={reduce ? false : { pathLength: 0 }}
              animate={{ pathLength: 1, opacity: both ? 1 : 0.35 }}
              transition={{ duration: reduce ? 0 : 0.5 }}
              key={state}
            />
          </svg>
          <AnimatePresence mode="wait" initial={false}>
            <motion.span
              key={state}
              initial={reduce ? false : { scale: 0.4, opacity: 0 }}
              animate={
                reduce || state !== "differ"
                  ? { scale: 1, opacity: 1, x: 0 }
                  : { scale: 1, opacity: 1, x: [0, -7, 7, -4, 4, 0] }
              }
              exit={{ opacity: 0, scale: reduce ? 1 : 0.6 }}
              transition={state === "differ" && !reduce ? { duration: 0.45, delay: 0.1 } : SPRING}
              className={cn(
                "relative z-10 grid size-10 place-items-center rounded-full border bg-surface",
                !both && "border-border",
                match && "border-success/50 bg-success/12",
                state === "differ" && "border-danger/50 bg-danger/12",
              )}
            >
              {match ? (
                <Check className="size-5" strokeWidth={3} aria-hidden />
              ) : state === "differ" ? (
                <X className="size-5" strokeWidth={3} aria-hidden />
              ) : (
                <ArrowDownToLine className="size-4 -rotate-90" aria-hidden />
              )}
            </motion.span>
          </AnimatePresence>
        </div>
        <FingerprintCell label="Recipient side: decapsulate" value={recipient} />
      </div>
      <p className={cn("text-sm", both ? (match ? "text-success" : "text-danger") : "text-muted-foreground")}>
        {!both
          ? "Run both steps to compare the fingerprints."
          : match
            ? "Fingerprints match. Both sides derived the same shared secret without sending it."
            : "Fingerprints differ. The recipient derived a different secret, and no error was raised."}
      </p>
    </div>
  );
}

interface KemOnlyPanelProps {
  publicKeyPem: string;
  privateKeyPem: string;
  /** From `capabilities.features.reveal_secrets`. */
  revealAllowed: boolean;
}

/** Encapsulate and decapsulate on their own, to show that a KEM only agrees a shared secret. */
export function KemOnlyPanel({ publicKeyPem, privateKeyPem, revealAllowed }: KemOnlyPanelProps) {
  const encap = useRunner<KemEncapsulateResponse>();
  const decap = useRunner<KemDecapsulateResponse>();
  const [tamper, setTamper] = useState(false);
  const [reveal, setReveal] = useState(false);
  const [flipped, setFlipped] = useState<number | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const tamperId = useId();
  const revealId = useId();
  const withReveal = reveal && revealAllowed;

  const doEncap = async () => {
    if (!publicKeyPem.trim()) {
      setProblem("Add a recipient public key in step 2 first.");
      return;
    }
    setProblem(null);
    decap.reset();
    setFlipped(null);
    await encap.run(() =>
      api.post<KemEncapsulateResponse>("/kem/encapsulate", { public_key_pem: publicKeyPem.trim(), reveal_secret: withReveal }),
    );
  };

  const doDecap = async () => {
    if (!encap.data) return;
    if (!privateKeyPem.trim()) {
      setProblem("Add the recipient private key in step 3 first.");
      return;
    }
    setProblem(null);
    let ct = encap.data.ciphertext_b64;
    let at: number | null = null;
    if (tamper) {
      const f = flipByte(ct, 0);
      ct = f.b64;
      at = f.index;
    }
    setFlipped(at);
    await decap.run(() =>
      api.post<KemDecapsulateResponse>("/kem/decapsulate", {
        private_key_pem: privateKeyPem.trim(),
        ciphertext_b64: ct,
        reveal_secret: withReveal,
      }),
    );
  };

  return (
    <StepPanel
      step={4}
      title="KEM only: agree a secret"
      icon={KeyRound}
      description="A KEM does not encrypt anything. It lets two parties end up with the same secret."
    >
      <div className="flex flex-wrap items-center gap-3">
        <RunButton onClick={doEncap} loading={encap.running} loadingLabel="Encapsulating">
          <Lock className="size-4" aria-hidden />
          Encapsulate
        </RunButton>
        <RunButton variant="outline" onClick={doDecap} disabled={!encap.data} loading={decap.running} loadingLabel="Decapsulating">
          <Unlock className="size-4" aria-hidden />
          Decapsulate
        </RunButton>
      </div>

      <div className="flex flex-wrap gap-x-8 gap-y-3">
        <div className="flex min-h-11 items-center gap-3">
          <Switch id={tamperId} checked={tamper} onCheckedChange={setTamper} />
          <Label htmlFor={tamperId}>Flip one bit of the ciphertext before decapsulating</Label>
        </div>
        {revealAllowed ? (
          <div className="flex min-h-11 items-center gap-3">
            <Switch id={revealId} checked={reveal} onCheckedChange={setReveal} />
            <Label htmlFor={revealId}>Reveal shared secrets (local mode only)</Label>
          </div>
        ) : null}
      </div>
      {withReveal ? (
        <p className="rounded-xl bg-warning/10 px-3 py-2 text-sm text-warning">
          Revealing sends the shared secret to this page. Never do this with a key you use for real data.
        </p>
      ) : null}

      {problem ? <ErrorNote error={new Error(problem)} /> : null}
      <ErrorNote error={encap.error} title="Encapsulation failed" />
      <ErrorNote error={decap.error} title="Decapsulation failed" />

      <Inset>
        <MatchIndicator sender={encap.data?.secret_fingerprint ?? null} recipient={decap.data?.secret_fingerprint ?? null} />
      </Inset>

      {encap.data ? (
        <TraceList label="KEM steps">
          <TraceStep
            icon={Lock}
            title="Encapsulate"
            timingMs={encap.data.timing_ms.encapsulate}
            bytes={encap.data.sizes.ciphertext}
            detail={<span>Produced a ciphertext and a {encap.data.sizes.shared_secret}-byte shared secret.</span>}
          >
            <p>
              The sender picks randomness and, using only the public key, derives a shared secret plus a ciphertext that
              carries it to the recipient. The ciphertext is not a message. It is the recipient&apos;s way of recomputing
              the same secret.
            </p>
          </TraceStep>
          {decap.data ? (
            <TraceStep
              icon={Unlock}
              title="Decapsulate"
              timingMs={decap.data.timing_ms.decapsulate}
              detail={flipped !== null ? <span>Bit flipped in byte {flipped} of the ciphertext first.</span> : undefined}
              explainTitle="Why a changed ciphertext gives no error"
            >
              <p>
                ML-KEM uses implicit rejection. If the ciphertext was modified, decapsulation does not fail. It returns a
                different, pseudo-random secret derived from the private key and the bad ciphertext. An attacker therefore
                learns nothing from an error, and the mismatch only shows up later, when something authenticated with the
                secret (like AES-GCM) fails to verify.
              </p>
            </TraceStep>
          ) : null}
        </TraceList>
      ) : null}

      {encap.data ? <CryptoBlock label="KEM ciphertext (base64)" value={encap.data.ciphertext_b64} format="base64" collapseAfterLines={3} /> : null}
      {withReveal && encap.data?.shared_secret_b64 ? (
        <CryptoBlock label="Shared secret, sender" value={encap.data.shared_secret_b64} secret collapseAfterLines={0} />
      ) : null}
      {withReveal && decap.data?.shared_secret_b64 ? (
        <CryptoBlock label="Shared secret, recipient" value={decap.data.shared_secret_b64} secret collapseAfterLines={0} />
      ) : null}

      <ExplainPanel title="KEM is not encryption">
        <p>
          ML-KEM (FIPS 203) only establishes a shared secret. To send a message you feed that secret into a key
          derivation function and an authenticated cipher. Step 2 does exactly that. The fingerprint here is a short hash
          of the secret, so you can compare both sides without revealing it.
        </p>
      </ExplainPanel>
    </StepPanel>
  );
}
