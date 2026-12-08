"use client";

import { Check, FileSignature, KeyRound, X } from "lucide-react";
import { useEffect, useState } from "react";
import { StatusPill } from "@/components/lz/badges";
import { Input } from "@/components/ui/input";
import { formatBytes } from "@/lib/format";
import { cn } from "@/lib/utils";
import { GuidedModule, type GuidedStep } from "../GuidedModule";
import { hasWebCrypto, sha256Hex } from "../browser-crypto";
import { Tile } from "../visuals";

const ORIGINAL = "Pay 100 EUR to Alice";

function useSha256(text: string): string {
  const [hex, setHex] = useState("");
  useEffect(() => {
    if (!hasWebCrypto()) return;
    let live = true;
    void sha256Hex(text).then((h) => {
      if (live) setHex(h);
    });
    return () => {
      live = false;
    };
  }, [text]);
  return hex;
}

function DigestView({ hex, against }: { hex: string; against: string }) {
  if (!hex) return <p className="text-xs text-muted-foreground">SHA-256 is unavailable in this context (WebCrypto needs a secure origin).</p>;
  return (
    <p className="font-mono text-[13px] leading-relaxed break-all" aria-label={`SHA-256 digest ${hex}`}>
      {hex.split("").map((c, i) => (
        <span key={i} className={cn(against && against[i] !== c && "rounded-sm bg-warning/25 text-warning")}>
          {c}
        </span>
      ))}
    </p>
  );
}

export function SignaturesModule() {
  const [message, setMessage] = useState(ORIGINAL);
  const original = useSha256(ORIGINAL);
  const current = useSha256(message);
  const changed = message !== ORIGINAL;

  const steps: GuidedStep[] = [
    {
      id: "keys",
      title: "A key pair: sign with one, verify with the other",
      body: (
        <>
          <p>
            A signature scheme has a private signing key and a public verification key. Anyone with the public key can check a signature; only the holder of the
            private key can produce one.
          </p>
          <p>Post-quantum signatures are larger. Sizes for two schemes (FIPS 204 for ML-DSA, RFC 8032 for Ed25519):</p>
        </>
      ),
      visual: (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <Tile icon={KeyRound} tone="primary" title="ML-DSA-65 (post-quantum)" sub={`Public key ${formatBytes(1952)} · signature ${formatBytes(3309)}`} />
          <Tile icon={KeyRound} tone="muted" title="Ed25519 (classical)" sub={`Public key ${formatBytes(32)} · signature ${formatBytes(64)}`} delay={0.12} />
        </div>
      ),
    },
    {
      id: "hash",
      title: "Hash the message first",
      body: (
        <>
          <p>
            Signing starts from a digest of the message, so a signature can cover any length of data. Change a single character and the digest changes
            completely. Edit the text below and watch which digits differ from the original’s digest (highlighted).
          </p>
          <p className="text-xs">The digest is computed for real with SHA-256 in your browser.</p>
        </>
      ),
      visual: (
        <div className="space-y-3">
          <label className="block text-sm font-medium" htmlFor="sig-msg">
            Message
          </label>
          <Input id="sig-msg" value={message} maxLength={80} onChange={(e) => setMessage(e.target.value)} className="h-10 rounded-xl font-mono text-sm" />
          <div className="rounded-2xl border border-border/60 bg-surface p-3">
            <p className="mb-1 text-xs text-muted-foreground">SHA-256</p>
            <DigestView hex={current} against={changed ? original : ""} />
          </div>
          <StatusPill tone="success">Real SHA-256 · browser WebCrypto</StatusPill>
        </div>
      ),
    },
    {
      id: "sign",
      title: "Sign the digest",
      body: (
        <p>
          The signer applies the private key to the digest and attaches the result to the message. ML-DSA signs with a lattice-based scheme (Module-LWE and
          Module-SIS). The signature is bound to this exact digest.
        </p>
      ),
      visual: (
        <div className="flex flex-wrap items-center justify-center gap-4">
          <Tile title="Message" sub={ORIGINAL} />
          <span aria-hidden>+</span>
          <Tile icon={FileSignature} tone="primary" title="Signature" sub={`Sign(private key, digest) · ${formatBytes(3309)} for ML-DSA-65`} delay={0.15} />
        </div>
      ),
    },
    {
      id: "verify",
      title: "Verify, and what tampering does",
      body: (
        <>
          <p>
            The verifier hashes the message they received and checks the signature against the public key. If the message changed in transit, the digest differs and
            verification fails. Toggle the edit below to see the outcome.
          </p>
          <p>A valid signature proves integrity and that the private key was used. It does not by itself say who owns that key.</p>
        </>
      ),
      visual: (
        <div className="space-y-3 text-center">
          <button
            type="button"
            aria-pressed={changed}
            onClick={() => setMessage(changed ? ORIGINAL : "Pay 900 EUR to Alice")}
            className="min-h-10 rounded-full border border-border px-4 text-sm outline-none transition-colors hover:bg-muted focus-visible:ring-3 focus-visible:ring-ring/50"
          >
            {changed ? "Restore the original message" : "Alter the message in transit"}
          </button>
          <p className="font-mono text-sm">{changed ? message : ORIGINAL}</p>
          {changed ? (
            <StatusPill tone="danger" icon={X}>
              Verification fails
            </StatusPill>
          ) : (
            <StatusPill tone="success" icon={Check}>
              Signature valid
            </StatusPill>
          )}
          <p className="text-xs text-muted-foreground">Illustration of the outcome. Run a real ML-DSA sign and verify in the Tampering and authentication module.</p>
        </div>
      ),
    },
  ];

  return <GuidedModule title="Digital signatures" description="Sign, hash and verify, and why one changed character breaks the check." steps={steps} />;
}
