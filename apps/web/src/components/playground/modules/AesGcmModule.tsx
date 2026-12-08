"use client";

import { AnimatePresence, motion } from "motion/react";
import { RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { StatusPill } from "@/components/lz/badges";
import { EASE, useReduced } from "@/components/lz/motion";
import { Panel } from "@/components/lz/Panel";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";
import {
  applyFlips,
  decryptDemo,
  encryptDemo,
  flipKey,
  hasWebCrypto,
  toHex,
  type AesDemoBox,
  type DecryptVerdict,
  type FlipTarget,
  type Flips,
} from "../browser-crypto";

const DEFAULT = "Transfer 100 EUR to Alice";

function ByteRow({
  title,
  target,
  bytes,
  flips,
  onFlip,
}: {
  title: string;
  target: FlipTarget;
  bytes: Uint8Array<ArrayBuffer>;
  flips: Flips;
  onFlip: (target: FlipTarget, i: number) => void;
}) {
  const shown = applyFlips(bytes, target, flips);
  return (
    <div>
      <h4 className="mb-1.5 text-xs font-semibold tracking-wide text-muted-foreground uppercase">
        {title} <span className="font-mono normal-case">({bytes.length} B)</span>
      </h4>
      <div className="flex flex-wrap gap-1">
        {Array.from(shown, (b, i) => {
          const on = flips[flipKey(target, i)];
          return (
            <button
              key={i}
              type="button"
              onClick={() => onFlip(target, i)}
              aria-pressed={Boolean(on)}
              aria-label={`${title} byte ${i + 1}, value ${b.toString(16).padStart(2, "0")}. ${on ? "Bit flipped. Press to restore." : "Press to flip one bit."}`}
              className={cn(
                "min-h-9 min-w-9 rounded-lg border px-1 font-mono text-[13px] tabular outline-none transition-colors focus-visible:ring-3 focus-visible:ring-ring/50",
                on ? "border-danger/60 bg-danger/15 text-danger" : "border-border bg-surface hover:bg-muted",
              )}
            >
              {b.toString(16).padStart(2, "0")}
            </button>
          );
        })}
      </div>
    </div>
  );
}

export function AesGcmModule() {
  const reduce = useReduced();
  const supported = hasWebCrypto();
  const [message, setMessage] = useState(DEFAULT);
  const [round, setRound] = useState(0);
  const [box, setBox] = useState<AesDemoBox | null>(null);
  const [flips, setFlips] = useState<Flips>({});
  const [verdict, setVerdict] = useState<DecryptVerdict | null>(null);

  useEffect(() => {
    if (!supported) return;
    let live = true;
    void encryptDemo(message || " ").then((b) => {
      if (!live) return;
      setBox(b);
      setFlips({});
    });
    return () => {
      live = false;
    };
  }, [message, round, supported]);

  useEffect(() => {
    if (!box) return;
    let live = true;
    void decryptDemo(box, flips).then((v) => {
      if (live) setVerdict(v);
    });
    return () => {
      live = false;
    };
  }, [box, flips]);

  function flip(target: FlipTarget, i: number) {
    const k = flipKey(target, i);
    setFlips((f) => {
      const next = { ...f };
      if (next[k]) delete next[k];
      else next[k] = true;
      return next;
    });
  }

  const blocks = box ? Math.max(1, Math.ceil(box.ciphertext.length / 16)) : 0;
  const nflips = Object.keys(flips).length;

  return (
    <section aria-label="AES-GCM protects data" className="space-y-4">
      <Panel
        title="AES-GCM protects the data"
        description="Symmetric encryption does the bulk work once the key is agreed. Flip a single bit and watch the authentication tag refuse it."
        actions={<StatusPill tone="success">Real AES-256-GCM · browser WebCrypto</StatusPill>}
        padding="lg"
      >
        {!supported ? (
          <p className="rounded-xl bg-warning/10 px-3 py-2 text-sm text-warning">
            WebCrypto is not available here (it needs a secure origin such as https or localhost), so this demo cannot run.
          </p>
        ) : (
          <div className="space-y-5">
            <div className="flex flex-wrap items-end gap-3">
              <div className="min-w-60 flex-1">
                <label htmlFor="aes-msg" className="mb-1.5 block text-sm font-medium">
                  Message
                </label>
                <Input id="aes-msg" value={message} maxLength={48} onChange={(e) => setMessage(e.target.value)} className="h-10 rounded-xl font-mono text-sm" />
              </div>
              <Button type="button" variant="outline" className="h-10 gap-2" onClick={() => setRound((r) => r + 1)}>
                <RefreshCw /> New key and nonce
              </Button>
            </div>

            {box ? (
              <div className="space-y-4 rounded-3xl border border-border/60 bg-gradient-to-b from-surface-2/60 to-surface p-4 sm:p-5">
                <ByteRow title="Nonce" target="nonce" bytes={box.nonce} flips={flips} onFlip={flip} />
                <ByteRow title="Ciphertext" target="ciphertext" bytes={box.ciphertext} flips={flips} onFlip={flip} />
                <ByteRow title="Authentication tag" target="tag" bytes={box.tag} flips={flips} onFlip={flip} />
                <p className="text-xs text-muted-foreground">Select any byte to flip its lowest bit, as an attacker or a noisy network might. Select again to restore it.</p>

                <div aria-live="polite" className="min-h-16">
                  <AnimatePresence mode="wait" initial={false}>
                    {verdict ? (
                      <motion.div
                        key={verdict.ok ? "ok" : "fail"}
                        initial={reduce ? false : { opacity: 0, y: 6 }}
                        animate={{ opacity: 1, y: 0 }}
                        exit={{ opacity: 0, transition: { duration: 0.1 } }}
                        transition={{ duration: 0.22, ease: EASE }}
                        className={cn("flex items-start gap-3 rounded-2xl border px-4 py-3", verdict.ok ? "border-success/40 bg-success/10" : "border-danger/40 bg-danger/10")}
                      >
                        {verdict.ok ? <ShieldCheck className="mt-0.5 size-5 shrink-0 text-success" aria-hidden /> : <ShieldAlert className="mt-0.5 size-5 shrink-0 text-danger" aria-hidden />}
                        <div className="text-sm">
                          <p className="font-semibold">{verdict.ok ? "Tag verified. Plaintext released." : "Authentication failed. No plaintext released."}</p>
                          <p className="mt-0.5 text-muted-foreground">
                            {verdict.ok ? (
                              <>
                                Decrypted: <span className="font-mono text-foreground">{verdict.plaintext}</span>
                              </>
                            ) : (
                              `${nflips} bit${nflips === 1 ? "" : "s"} changed. GCM checks the tag before it returns anything, so a modified package is rejected, not decrypted into garbage.`
                            )}
                          </p>
                        </div>
                      </motion.div>
                    ) : null}
                  </AnimatePresence>
                </div>
              </div>
            ) : null}
          </div>
        )}
      </Panel>

      {box ? (
        <Panel title="Counter blocks and the tag" padding="lg">
          <div className="max-w-[75ch] space-y-3 text-sm leading-relaxed text-muted-foreground">
            <p>
              GCM turns AES into a stream cipher. It builds counter blocks from the 12-byte nonce and a 32-bit counter, encrypts each block with the key, and XORs the result
              with 16 bytes of message. The nonce must never repeat under one key.
            </p>
            <ul className="space-y-1.5 font-mono text-xs">
              <li className="rounded-lg bg-surface-2 px-3 py-1.5">
                J0 = {toHex(box.nonce)}‖00000001 <span className="font-sans text-muted-foreground">(masks the tag)</span>
              </li>
              {Array.from({ length: blocks }, (_, n) => (
                <li key={n} className="rounded-lg bg-surface-2 px-3 py-1.5">
                  block {n + 1} = {toHex(box.nonce)}‖{(n + 2).toString(16).padStart(8, "0")} <span className="font-sans">XOR message bytes {n * 16 + 1} to {Math.min((n + 1) * 16, box.ciphertext.length)}</span>
                </li>
              ))}
            </ul>
            <p>
              The 16-byte tag is a keyed hash (GHASH) over the ciphertext, masked with J0. Any change to the ciphertext, nonce or tag makes the recomputed tag differ. See
              NIST SP 800-38D. The key here is random per run, non-extractable, and never leaves your browser.
            </p>
          </div>
        </Panel>
      ) : null}
    </section>
  );
}
