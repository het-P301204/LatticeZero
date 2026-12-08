"use client";

import { BookOpen, TriangleAlert } from "lucide-react";
import type { ReactNode } from "react";
import { CryptoBlock } from "@/components/lz/CryptoBlock";
import { SizeBadge, StatusPill, TimingBadge } from "@/components/lz/badges";
import { Inset } from "@/components/lz/Panel";
import { KEM_STEPS, type IoItem } from "./kem-model";
import { truncHex } from "./fingerprint";
import type { RealRun } from "./real-kem";

function IoList({ title, items }: { title: string; items: IoItem[] }) {
  return (
    <div>
      <h4 className="mb-2 text-xs font-semibold tracking-wide text-muted-foreground uppercase">{title}</h4>
      <ul className="space-y-1.5">
        {items.map((it) => (
          <li key={it.label} className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm">
            <span>{it.label}</span>
            {it.bytes ? <SizeBadge bytes={it.bytes} /> : null}
            {it.note ? <span className="text-xs text-muted-foreground">{it.note}</span> : null}
          </li>
        ))}
      </ul>
    </div>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-sm">
      <span className="min-w-28 text-muted-foreground">{label}</span>
      {children}
    </div>
  );
}

const Fp = ({ hex }: { hex: string }) => <code className="rounded-md bg-background/60 px-1.5 py-0.5 font-mono text-xs tabular">{hex}</code>;

/** Real, non-secret values for one step. Returns null when the step has nothing to bind. */
function RealReadout({ step, run }: { step: number; run: RealRun }) {
  switch (step) {
    case 0:
      return (
        <>
          <Row label="Timing">
            <TimingBadge ms={run.keygen.ms} label="keygen" />
            <SizeBadge bytes={run.keygen.publicKeyBytes} label="public" />
            <SizeBadge bytes={run.keygen.privateKeyBytes} label="private" />
          </Row>
          <Row label="Public key SHA-256">
            <Fp hex={run.keygen.fingerprint} />
          </Row>
          <CryptoBlock label={`Public key (first 48 of ${run.keygen.publicKeyBytes} bytes, hex)`} format="hex" value={truncHex(run.keygen.publicKeyHex, 48)} collapseAfterLines={3} />
          <p className="text-xs text-muted-foreground">The private key is held in memory only for this run. It is never displayed or stored.</p>
        </>
      );
    case 1:
      return (
        <Row label="On the wire">
          <SizeBadge bytes={run.keygen.publicKeyBytes} label="ek" />
          <Fp hex={run.keygen.fingerprint} />
        </Row>
      );
    case 2:
      return (
        <>
          <Row label="Timing">
            <TimingBadge ms={run.encaps.ms} label="encapsulate" />
            <SizeBadge bytes={run.encaps.ciphertextBytes} label="ciphertext" />
          </Row>
          <Row label="Bob's secret fingerprint">
            <Fp hex={run.encaps.secretFingerprint} />
          </Row>
          <CryptoBlock label={`KEM ciphertext (first 48 of ${run.encaps.ciphertextBytes} bytes, hex)`} format="hex" value={truncHex(run.encaps.ciphertextHex, 48)} collapseAfterLines={3} />
        </>
      );
    case 3:
      return (
        <Row label="On the wire">
          <SizeBadge bytes={run.encaps.ciphertextBytes} label="c" />
        </Row>
      );
    case 4:
      return (
        <Row label="Alice's secret fingerprint">
          <Fp hex={run.decaps.secretFingerprint} />
          <TimingBadge ms={run.decaps.ms} label="decapsulate" />
        </Row>
      );
    case 5:
      return (
        <>
          <Row label="Alice">
            <Fp hex={run.decaps.secretFingerprint} />
          </Row>
          <Row label="Bob">
            <Fp hex={run.encaps.secretFingerprint} />
          </Row>
          <StatusPill tone={run.secretsMatch ? "success" : "danger"}>{run.secretsMatch ? "Fingerprints match" : "Fingerprints differ"}</StatusPill>
        </>
      );
    case 6:
      return (
        <>
          <Row label="KDF">
            <code className="font-mono text-xs">{run.encrypt.kdf}</code>
            <TimingBadge ms={run.encrypt.ms.kdf} label="kdf" />
          </Row>
          <CryptoBlock label="Salt (hex)" format="hex" value={run.encrypt.saltHex} collapseAfterLines={2} />
          <p className="text-xs text-muted-foreground">
            The message package comes from POST /encryption/encrypt, which performs its own fresh encapsulation. Its secret is separate from the
            standalone one in steps 3 to 6. Both are real. The derived key is never returned by the API.
          </p>
        </>
      );
    case 7:
      return (
        <>
          <Row label="Sizes">
            <SizeBadge bytes={run.encrypt.packageBytes} label="package" />
            <SizeBadge bytes={run.encrypt.headerBytes} label="header" />
            <SizeBadge bytes={run.encrypt.overheadBytes} label="overhead" />
            <SizeBadge bytes={run.encrypt.plaintextBytes} label="plaintext" />
          </Row>
          <Row label="Timing">
            <TimingBadge ms={run.encrypt.ms.encrypt} label="encrypt" />
            <TimingBadge ms={run.encrypt.ms.total} label="total" />
          </Row>
          <CryptoBlock label={`Nonce (${run.encrypt.aead}, hex)`} format="hex" value={run.encrypt.nonceHex} collapseAfterLines={2} />
          <CryptoBlock label="Ciphertext (hex)" format="hex" value={truncHex(run.encrypt.ciphertextHex, 48)} collapseAfterLines={3} />
          <CryptoBlock label="Authentication tag (hex)" format="hex" value={run.encrypt.tagHex} collapseAfterLines={2} />
        </>
      );
    case 8:
      return (
        <>
          <Row label="Result">
            <StatusPill tone={run.decrypt.authenticated ? "success" : "danger"}>{run.decrypt.authenticated ? "Tag verified" : "Authentication failed"}</StatusPill>
            <StatusPill tone={run.decrypt.plaintextMatches ? "success" : "danger"}>
              {run.decrypt.plaintextMatches ? "Plaintext matches" : "Plaintext differs"}
            </StatusPill>
          </Row>
          <Row label="Timing">
            <TimingBadge ms={run.decrypt.ms.decapsulate} label="decapsulate" />
            <TimingBadge ms={run.decrypt.ms.decrypt} label="decrypt" />
            <TimingBadge ms={run.decrypt.ms.total} label="total" />
          </Row>
        </>
      );
    default:
      return null;
  }
}

interface StepPanelProps {
  step: number;
  /** Shown only when real mode is on and a run finished. */
  real: RealRun | null;
}

export function StepPanel({ step, real }: StepPanelProps) {
  const def = KEM_STEPS[step];
  return (
    <div className="space-y-4">
      <div>
        <p className="text-xs font-semibold tracking-wide text-primary-text uppercase">
          Step {step + 1} of {KEM_STEPS.length}
        </p>
        <h3 className="mt-1 text-xl">{def.title}</h3>
        <p className="mt-2 text-sm leading-relaxed text-muted-foreground">{def.what}</p>
      </div>

      <div className="grid grid-cols-1 gap-5 sm:grid-cols-2">
        <IoList title="Inputs" items={def.inputs} />
        <IoList title="Outputs" items={def.outputs} />
      </div>

      <p className="flex items-center gap-2 text-sm">
        <BookOpen className="size-4 shrink-0 text-primary-text" aria-hidden />
        <span className="text-muted-foreground">Standard:</span> {def.reference}
      </p>

      {def.caveat ? (
        <p className="flex items-start gap-2 rounded-xl bg-warning/10 px-3 py-2 text-sm text-warning">
          <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden />
          <span>{def.caveat}</span>
        </p>
      ) : null}

      {real ? (
        <Inset className="space-y-3" aria-label="Real operation values">
          <StatusPill tone="success">Real operation · measured</StatusPill>
          <RealReadout step={step} run={real} />
        </Inset>
      ) : null}
    </div>
  );
}
