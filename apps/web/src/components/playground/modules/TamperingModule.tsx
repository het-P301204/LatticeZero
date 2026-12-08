"use client";

import { FileSignature, PackageOpen, Play, Shuffle } from "lucide-react";
import { useCallback, useState, type ReactNode } from "react";
import { StatusPill, TimingBadge, SizeBadge } from "@/components/lz/badges";
import { Inset, Panel } from "@/components/lz/Panel";
import { Button } from "@/components/ui/button";
import { isApiError } from "@/lib/api/client";
import { useCapabilities } from "@/lib/api/hooks";
import { Appear } from "../visuals";
import { runPackageTamper, runSignatureTamper, type PackageTamperResult, type SignatureTamperResult } from "../tamper-tests";

const MESSAGE = "Pay 100 EUR to Alice.";

type Run<T> = { status: "idle" | "running" | "done" | "error"; data?: T; error?: string };

function useRun<T>(fn: () => Promise<T>) {
  const [state, setState] = useState<Run<T>>({ status: "idle" });
  const run = useCallback(async () => {
    setState({ status: "running" });
    try {
      setState({ status: "done", data: await fn() });
    } catch (e) {
      setState({ status: "error", error: isApiError(e) ? e.message : "The real operation failed unexpectedly." });
    }
  }, [fn]);
  return [state, run] as const;
}

const runPkg = () => runPackageTamper(MESSAGE);
const runSig = () => runSignatureTamper(MESSAGE);

function TestCard({
  icon: Icon,
  title,
  blurb,
  state,
  onRun,
  disabledReason,
  children,
}: {
  icon: typeof Play;
  title: string;
  blurb: string;
  state: Run<unknown>;
  onRun: () => void;
  disabledReason: string | null;
  children: ReactNode;
}) {
  return (
    <Panel title={title} icon={Icon} description={blurb} padding="lg">
      <div className="space-y-4">
        <div className="flex flex-wrap items-center gap-3">
          <Button type="button" className="h-10 gap-2" onClick={onRun} disabled={Boolean(disabledReason) || state.status === "running"}>
            <Play /> {state.status === "running" ? "Running…" : "Run real test"}
          </Button>
          {disabledReason ? <span className="text-sm text-muted-foreground">{disabledReason}</span> : null}
        </div>
        <div aria-live="polite">
          {state.status === "error" ? <p className="rounded-xl bg-danger/10 px-3 py-2 text-sm text-danger">{state.error}</p> : null}
          {state.status === "done" ? (
            <Appear>
              <Inset className="space-y-3">
                <StatusPill tone="success">Real operation · measured</StatusPill>
                {children}
              </Inset>
            </Appear>
          ) : null}
        </div>
      </div>
    </Panel>
  );
}

export function TamperingModule() {
  const caps = useCapabilities();
  const [pkg, runPackage] = useRun<PackageTamperResult>(runPkg);
  const [sig, runSignature] = useRun<SignatureTamperResult>(runSig);
  const reason = caps.loading ? "Checking the engine." : caps.offline ? "Engine offline. Start the API and reload to run real tests." : null;
  const p = pkg.data;
  const s = sig.data;

  return (
    <section aria-label="Tampering and authentication" className="space-y-4">
      <Panel
        title="Tampering and authentication"
        description="Encryption alone hides data. Authentication is what tells you it was not changed. Run both checks on the real engine."
        padding="lg"
      >
        <p className="max-w-[75ch] text-sm text-muted-foreground">
          Each test below uses the message <span className="font-mono text-foreground">{MESSAGE}</span>, generates fresh keys, and then changes one bit or one character. Nothing
          is stored and no secret is shown.
        </p>
      </Panel>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <TestCard
          icon={PackageOpen}
          title="Encrypted package"
          blurb="Encrypt with ML-KEM-768 and AES-256-GCM, flip one bit in the tag, then try to decrypt."
          state={pkg}
          onRun={() => void runPackage()}
          disabledReason={reason}
        >
          {p ? (
            <div className="space-y-2 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <SizeBadge bytes={p.packageBytes} label="package" />
                <TimingBadge ms={p.encryptMs} label="encrypt" />
                <TimingBadge ms={p.intactMs} label="decrypt" />
              </div>
              <p>
                <StatusPill tone={p.intactOk ? "success" : "danger"}>{p.intactOk ? "Intact package: decrypted and authenticated" : "Intact package failed"}</StatusPill>
              </p>
              <p>
                {p.tamperedAccepted ? (
                  <StatusPill tone="danger">Tampered package was accepted (unexpected)</StatusPill>
                ) : (
                  <StatusPill tone="success">
                    Tampered package rejected: <code className="font-mono">{p.tamperedCode}</code>
                  </StatusPill>
                )}
              </p>
              <p className="text-xs text-muted-foreground">The error is deliberately generic, so it does not reveal which check failed.</p>
            </div>
          ) : null}
        </TestCard>

        <TestCard
          icon={FileSignature}
          title="Digital signature"
          blurb="Sign with ML-DSA-65, then verify the original and a copy with one character changed."
          state={sig}
          onRun={() => void runSignature()}
          disabledReason={reason}
        >
          {s ? (
            <div className="space-y-2 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <SizeBadge bytes={s.signatureBytes} label="signature" />
                <TimingBadge ms={s.signMs} label="sign" />
                <TimingBadge ms={s.verifyMs} label="verify" />
              </div>
              <p>
                <StatusPill tone={s.validOriginal ? "success" : "danger"}>{s.validOriginal ? "Original message: valid" : "Original message: invalid"}</StatusPill>
              </p>
              <p>
                <StatusPill tone={s.validAltered ? "danger" : "success"}>{s.validAltered ? "Altered message accepted (unexpected)" : "Altered message: rejected"}</StatusPill>
              </p>
              {s.alteredReason ? <p className="text-xs text-muted-foreground">Engine reason: {s.alteredReason}</p> : null}
            </div>
          ) : null}
        </TestCard>
      </div>

      <Panel title="A quirk of ML-KEM: implicit rejection" icon={Shuffle} padding="lg">
        <div className="max-w-[75ch] space-y-2 text-sm leading-relaxed text-muted-foreground">
          <p>
            If an attacker modifies the KEM ciphertext, ML-KEM decapsulation does not return an error. By design it returns a different, pseudo-random secret
            (FIPS 203 §7.3). That prevents leaking information through error behaviour.
          </p>
          <p>
            The tampering is then caught one layer up: the derived AES key is wrong, so AES-GCM’s tag check fails, as in the package test. Authentication therefore comes
            from the AEAD and, for identity, from signatures or certificates, not from the KEM itself.
          </p>
        </div>
      </Panel>
    </section>
  );
}
