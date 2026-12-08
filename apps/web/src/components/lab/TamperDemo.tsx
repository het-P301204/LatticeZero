"use client";

import { motion } from "motion/react";
import { Check, FileJson, Pencil, PenLine, RotateCcw, ShieldCheck, ShieldX, Wand2 } from "lucide-react";
import { useState } from "react";
import { AlgorithmSelect } from "@/components/lz/AlgorithmSelect";
import { Inset } from "@/components/lz/Panel";
import { StatusPill, TimingBadge } from "@/components/lz/badges";
import { EASE, useReduced } from "@/components/lz/motion";
import { api } from "@/lib/api/client";
import type { SignResponse, SignatureKeygenResponse, VerifyResponse } from "@/lib/api/types";
import { cn } from "@/lib/utils";
import { ErrorNote } from "./errors";
import { useDefaultAlgorithm } from "@/components/assess/use-api";
import { SIGNATURE_OPTIONS } from "./signatureOptions";
import { RunButton, StepPanel, TracePanel, Workbench, useRunner, type TraceEntry } from "./ui";

const SIGNATURE_VALUES = SIGNATURE_OPTIONS.map((o) => o.value);

const SAMPLE = "Pay Alice 100 credits on 2027-01-15.";
const CHANGE_AT = SAMPLE.indexOf("100");
const REPLACEMENT = "9";
const MODIFIED = SAMPLE.slice(0, CHANGE_AT) + REPLACEMENT + SAMPLE.slice(CHANGE_AT + 1);

/** The sample sentence with one highlighted character. The highlight flashes in once. */
function Sentence({ text, mark, flash }: { text: string; mark: boolean; flash: boolean }) {
  const reduce = useReduced();
  return (
    <p className="font-mono text-base break-words" aria-label={mark ? `${text}. The character at position ${CHANGE_AT + 1} was changed.` : text}>
      {[...text].map((ch, i) =>
        mark && i === CHANGE_AT ? (
          <motion.span
            key={i}
            aria-hidden
            initial={flash && !reduce ? { scale: 2.2, backgroundColor: "rgba(244,113,116,0.95)" } : false}
            animate={{ scale: 1, backgroundColor: "rgba(245,181,68,0.28)" }}
            transition={{ duration: 0.9, ease: EASE }}
            className="inline-block rounded px-0.5 font-semibold text-warning underline decoration-warning decoration-2 underline-offset-4"
          >
            {ch}
          </motion.span>
        ) : (
          <span key={i} aria-hidden>
            {ch}
          </span>
        ),
      )}
    </p>
  );
}

const STEPS = [
  { title: "Sign the sample text", body: "A fresh key pair is generated and the sentence is signed with the private key." },
  { title: "Verify the original", body: "The unchanged sentence is checked against the signature. This should pass." },
  { title: "Change one character", body: "A single digit is edited. No request is made in this step." },
  { title: "Verify the modified text", body: "The same signature is checked against the edited sentence." },
  { title: "What happened", body: "" },
] as const;

/** Guided five-step demonstration that every verification result comes from a real API call. */
export function TamperDemo() {
  const reduce = useReduced();
  const [alg, setAlg] = useDefaultAlgorithm("default_signature", SIGNATURE_VALUES, "ML-DSA-65");
  const [done, setDone] = useState(0);
  const [key, setKey] = useState<SignatureKeygenResponse | null>(null);
  const [signed, setSigned] = useState<SignResponse | null>(null);
  const [v1, setV1] = useState<VerifyResponse | null>(null);
  const [v2, setV2] = useState<VerifyResponse | null>(null);
  const act = useRunner<true>();

  const reset = () => {
    act.reset();
    setDone(0);
    setKey(null);
    setSigned(null);
    setV1(null);
    setV2(null);
  };

  const next = async () => {
    if (done === 0) {
      const ok = await act.run(async () => {
        const k = await api.post<SignatureKeygenResponse>("/signatures/keygen", { algorithm: alg });
        setKey(k);
        const s = await api.post<SignResponse>("/signatures/sign", { private_key_pem: k.private_key_pem, message: SAMPLE });
        setSigned(s);
        return true as const;
      });
      if (ok) setDone(1);
    } else if (done === 1 && key && signed) {
      const ok = await act.run(async () => {
        setV1(
          await api.post<VerifyResponse>("/signatures/verify", {
            public_key_pem: key.public_key_pem,
            message: SAMPLE,
            signature_b64: signed.signature_b64,
          }),
        );
        return true as const;
      });
      if (ok) setDone(2);
    } else if (done === 2) {
      setDone(3);
    } else if (done === 3 && key && signed) {
      const ok = await act.run(async () => {
        setV2(
          await api.post<VerifyResponse>("/signatures/verify", {
            public_key_pem: key.public_key_pem,
            message: MODIFIED,
            signature_b64: signed.signature_b64,
          }),
        );
        return true as const;
      });
      if (ok) setDone(4);
    }
  };

  const labels = ["Sign sample text", "Verify original", "Change one character", "Verify modified text"];

  const entries: TraceEntry[] = [];
  if (key)
    entries.push({
      id: `kg-${key.fingerprint}`,
      icon: Wand2,
      title: `Generate ${key.algorithm} key pair`,
      timingMs: key.timing_ms.keygen,
      bytes: key.sizes.public_key,
    });
  if (signed)
    entries.push({
      id: `sign-${signed.signature_b64.slice(0, 12)}`,
      icon: PenLine,
      title: "Sign the original sentence",
      timingMs: signed.timing_ms.sign,
      bytes: signed.sizes.signature,
    });
  if (v1)
    entries.push({
      id: `v1-${v1.timing_ms.verify}`,
      icon: ShieldCheck,
      title: v1.valid ? "Original verifies" : "Original did not verify",
      status: v1.valid ? "done" : "error",
      timingMs: v1.timing_ms.verify,
      detail: `Input SHA-256 ${v1.message_sha256.slice(0, 16)}…`,
    });
  if (done >= 3)
    entries.push({
      id: "edit",
      icon: Pencil,
      title: "One character changed",
      detail: `Position ${CHANGE_AT + 1}: ${SAMPLE[CHANGE_AT]} became ${REPLACEMENT}. Local edit, no request.`,
    });
  if (v2)
    entries.push({
      id: `v2-${v2.timing_ms.verify}`,
      icon: ShieldX,
      title: v2.valid ? "Modified text verifies" : "Modified text is rejected",
      status: v2.valid ? "done" : "error",
      timingMs: v2.timing_ms.verify,
      detail: `Input SHA-256 ${v2.message_sha256.slice(0, 16)}… (different from the original)`,
      explain: <p>The hash of the edited sentence differs from the hash that was signed, so the same signature cannot match.</p>,
    });

  return (
    <Workbench
      left={
        <StepPanel
          icon={FileJson}
          title="Tamper demo"
          description="Sign a sentence, change one character, and watch verification fail. Every result comes from the engine."
          actions={
            done > 0 ? (
              <RunButton variant="outline" size="default" onClick={reset} className="min-h-11 sm:min-h-10">
                <RotateCcw className="size-4" aria-hidden />
                Start over
              </RunButton>
            ) : null
          }
        >
          <AlgorithmSelect
            options={SIGNATURE_OPTIONS}
            value={alg}
            onValueChange={setAlg}
            label="Algorithm"
            disabled={done > 0 || act.running}
          />

          <Inset className="space-y-3">
            <div>
              <p className="mb-1 text-xs text-muted-foreground">{done >= 3 ? "Signed sentence" : "Sentence"}</p>
              <Sentence text={SAMPLE} mark={false} flash={false} />
            </div>
            {done >= 3 ? (
              <div>
                <p className="mb-1 text-xs text-muted-foreground">
                  Edited sentence (position {CHANGE_AT + 1}: {SAMPLE[CHANGE_AT]} to {REPLACEMENT})
                </p>
                <Sentence text={MODIFIED} mark flash />
              </div>
            ) : null}
          </Inset>

          <ol className="space-y-3" aria-label="Tamper demo steps">
            {STEPS.map((s, i) => {
              const complete = done > i;
              const current = done === i;
              const locked = done < i;
              return (
                <li
                  key={s.title}
                  aria-current={current ? "step" : undefined}
                  className={cn(
                    "flex gap-4 rounded-2xl border p-4 transition-colors",
                    current ? "border-primary/50 bg-primary/8" : "border-border/60",
                    locked && "opacity-60",
                  )}
                >
                  <span
                    className={cn(
                      "grid size-8 shrink-0 place-items-center rounded-full border text-sm font-medium tabular",
                      complete ? "border-success/40 bg-success/12 text-success" : "border-border bg-surface-2",
                    )}
                  >
                    {complete ? <Check className="size-4" aria-hidden /> : i + 1}
                    <span className="sr-only">{complete ? " completed" : locked ? " not started" : " current"}</span>
                  </span>
                  <div className="min-w-0 flex-1 space-y-2">
                    <p className="font-medium">{s.title}</p>
                    {i < 4 ? <p className="text-sm text-muted-foreground">{s.body}</p> : null}

                    {i === 1 && v1 ? (
                      <div aria-live="polite" className="flex flex-wrap items-center gap-2">
                        <StatusPill tone={v1.valid ? "success" : "danger"}>{v1.valid ? "Valid" : "Invalid"}</StatusPill>
                        <TimingBadge ms={v1.timing_ms.verify} label="verify" />
                      </div>
                    ) : null}
                    {i === 3 && v2 ? (
                      <div aria-live="polite" className="space-y-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <StatusPill tone={v2.valid ? "success" : "danger"}>{v2.valid ? "Valid" : "Invalid"}</StatusPill>
                          <TimingBadge ms={v2.timing_ms.verify} label="verify" />
                        </div>
                        {v2.reason ? <p className="text-sm text-muted-foreground">Engine reason: {v2.reason}</p> : null}
                      </div>
                    ) : null}

                    {i === 4 && done >= 4 ? (
                      <motion.div
                        initial={reduce ? false : { opacity: 0, y: 6 }}
                        animate={{ opacity: 1, y: 0 }}
                        transition={{ duration: 0.24, ease: EASE }}
                        className="space-y-2 text-sm text-muted-foreground"
                      >
                        <p>
                          The signature covers a hash of the exact bytes. Changing one character gives a completely
                          different hash, so the signature that matched the original no longer matches. Nothing about the
                          edit had to be detected: the check simply fails.
                        </p>
                        <p>
                          That is integrity plus proof that the signer held the private key. It does not hide the text, and it does not
                          say who the key belongs to.
                        </p>
                      </motion.div>
                    ) : null}

                    {current && i < 4 ? (
                      <RunButton
                        onClick={next}
                        loading={act.running}
                        loadingLabel="Working"
                        variant={i === 2 ? "outline" : "default"}
                      >
                        {labels[i]}
                      </RunButton>
                    ) : null}
                  </div>
                </li>
              );
            })}
          </ol>
          <ErrorNote error={act.error} title="This step failed" />
        </StepPanel>
      }
      right={<TracePanel entries={entries} label="Tamper demo steps" emptyText="Start the demo and each real operation appears here." />}
    />
  );
}
