"use client";

import { motion } from "motion/react";
import { Cpu, Eraser, KeyRound, Lock, PackageOpen, ShieldCheck, ShieldX, Unlock, Wand2 } from "lucide-react";
import { useDefaultAlgorithm } from "@/components/assess/use-api";
import { useId, useRef, useState } from "react";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { AlgorithmSelect, type AlgorithmOption } from "@/components/lz/AlgorithmSelect";
import { Button } from "@/components/ui/button";
import { CryptoBlock } from "@/components/lz/CryptoBlock";
import { ExplainPanel } from "@/components/lz/ExplainPanel";
import { Inset } from "@/components/lz/Panel";
import { ProcessingNotice } from "@/components/lz/states";
import { SizeBadge, StatusPill, TimingBadge } from "@/components/lz/badges";
import { EASE, useReduced } from "@/components/lz/motion";
import { api, isApiError } from "@/lib/api/client";
import { useCapabilities } from "@/lib/api/hooks";
import type {
  DecryptResponse,
  EncryptResponse,
  KemAlgorithm,
  KemKeygenResponse,
} from "@/lib/api/types";
import { base64ByteLength, formatBytes, formatInt } from "@/lib/format";
import { useLabKeys } from "@/lib/lab-keys";
import { ErrorNote } from "./errors";
import { armoredToBase64, flipByte, utf8Length } from "./http";
import { KemOnlyPanel } from "./KemOnlyPanel";
import {
  Facts,
  PemField,
  RunButton,
  SegmentStrip,
  StepPanel,
  TextField,
  TracePanel,
  Workbench,
  useRunner,
  type Segment,
  type TraceEntry,
} from "./ui";

const KEM_OPTIONS: AlgorithmOption<KemAlgorithm>[] = [
  { value: "ML-KEM-512", description: "Security category 1. Smallest keys, fastest." },
  { value: "ML-KEM-768", description: "Security category 3. The default choice." },
  { value: "ML-KEM-1024", description: "Security category 5. Largest margin." },
];

const KEM_VALUES = KEM_OPTIONS.map((o) => o.value);

const DEFAULT_MESSAGE = "Meet at the lattice, 09:00. Bring the second key.";

/** Entry point: keyed so "Clear session" remounts every step with fresh state. */
export function EncryptionWorkbench() {
  const keys = useLabKeys();
  const [epoch, setEpoch] = useState(0);
  return (
    <Bench
      key={epoch}
      onClear={() => {
        keys.clear();
        setEpoch((e) => e + 1);
      }}
    />
  );
}

function Bench({ onClear }: { onClear: () => void }) {
  const caps = useCapabilities();
  const keys = useLabKeys();
  const reduce = useReduced();
  const tamperId = useId();

  const available = (id: string) => caps.data?.algorithms.find((a) => a.id === id)?.available !== false;
  const options = KEM_OPTIONS.map((o) => ({ ...o, disabled: !available(o.value) }));
  const [alg, setAlg] = useDefaultAlgorithm("default_kem", KEM_VALUES, "ML-KEM-768");

  const [pubPem, setPubPem] = useState("");
  const [priv, setPriv] = useState("");
  const [message, setMessage] = useState(DEFAULT_MESSAGE);
  const [pkgText, setPkgText] = useState("");
  const [tamper, setTamper] = useState(false);
  const [tampered, setTampered] = useState<{ index: number; total: number } | null>(null);
  const [encProblems, setEncProblems] = useState<{ pub?: string; msg?: string }>({});
  const [decProblems, setDecProblems] = useState<{ priv?: string; pkg?: string }>({});
  const errSeq = useRef(0);
  const [errIds, setErrIds] = useState<{ kg: number; enc: number; dec: number }>({ kg: 0, enc: 0, dec: 0 });

  const kg = useRunner<KemKeygenResponse>();
  const enc = useRunner<EncryptResponse>();
  const dec = useRunner<DecryptResponse>();

  const maxBytes = caps.data?.limits.max_message_bytes ?? 65536;
  const msgBytes = utf8Length(message);

  const markError = (which: "kg" | "enc" | "dec") => setErrIds((p) => ({ ...p, [which]: ++errSeq.current }));

  const generate = async () => {
    const res = await kg.run(() => api.post<KemKeygenResponse>("/kem/keygen", { algorithm: alg }));
    if (!res) return markError("kg");
    keys.addKey({
      kind: "kem",
      algorithm: res.algorithm,
      publicKeyPem: res.public_key_pem,
      privateKeyPem: res.private_key_pem,
      fingerprint: res.fingerprint,
    });
    setPubPem(res.public_key_pem);
    setPriv(res.private_key_pem);
    setPkgText("");
    setTampered(null);
    enc.reset();
    dec.reset();
  };

  const encrypt = async () => {
    const p: { pub?: string; msg?: string } = {};
    if (!pubPem.trim()) p.pub = "Add the recipient's public key: generate one in step 1, paste it, or import a .pem file.";
    if (!message) p.msg = "Enter a message to encrypt.";
    else if (msgBytes > maxBytes) p.msg = `The message is ${formatInt(msgBytes)} bytes. The limit is ${formatInt(maxBytes)} bytes.`;
    setEncProblems(p);
    if (p.pub || p.msg) return;
    dec.reset();
    setTampered(null);
    const res = await enc.run(() =>
      api.post<EncryptResponse>("/encryption/encrypt", { public_key_pem: pubPem.trim(), plaintext: message }),
    );
    if (res) setPkgText(res.armored);
    else markError("enc");
  };

  const decrypt = async () => {
    const p: { priv?: string; pkg?: string } = {};
    if (!priv.trim()) p.priv = "Add the recipient's private key.";
    if (!pkgText.trim()) p.pkg = "Paste the encrypted package, or encrypt a message in step 2 first.";
    setDecProblems(p);
    if (p.priv || p.pkg) return;
    let pkg = pkgText.trim();
    setTampered(null);
    if (tamper) {
      try {
        const b64 = armoredToBase64(pkg);
        const f = flipByte(b64, -1);
        pkg = f.b64;
        setTampered({ index: f.index, total: base64ByteLength(b64) });
      } catch {
        setDecProblems({ pkg: "The package could not be read, so no byte could be changed. Paste the full armored text." });
        return;
      }
    }
    const res = await dec.run(() => api.post<DecryptResponse>("/encryption/decrypt", { private_key_pem: priv.trim(), package: pkg }));
    if (!res) markError("dec");
  };

  /* ---------------- trace ---------------- */
  const entries: TraceEntry[] = [];
  if (kg.running) entries.push({ id: "kg-run", icon: KeyRound, title: "Generate key pair", status: "running" });
  if (kg.data) {
    const k = kg.data;
    entries.push({
      id: `kg-${k.fingerprint}`,
      icon: KeyRound,
      title: `Generate ${k.algorithm} key pair`,
      timingMs: k.timing_ms.keygen,
      bytes: k.sizes.public_key,
      detail: <span className="font-mono text-xs">fingerprint {k.fingerprint.slice(0, 16)}…</span>,
      explain: (
        <p>
          Key generation produced a public encapsulation key and a private decapsulation key. Anyone may hold the public
          key. Keep the private key secret: it is the only way to recover what is encrypted to this recipient.
        </p>
      ),
    });
  }
  if (kg.error) {
    entries.push({ id: `kg-err-${errIds.kg}`, icon: KeyRound, title: "Generate key pair", status: "error", detail: "Key generation failed. See the message in step 1." });
  }
  if (enc.running) entries.push({ id: "enc-run", icon: Lock, title: "Encrypt message", status: "running" });
  if (enc.data) {
    const e = enc.data;
    const k = `enc-${e.fields.nonce_b64}`;
    entries.push(
      {
        id: `${k}-encap`,
        icon: Lock,
        title: "Encapsulate",
        timingMs: e.timing_ms.encapsulate,
        bytes: e.sizes.kem_ciphertext,
        detail: `${e.algorithm} produced a fresh shared secret and its KEM ciphertext.`,
        explain: (
          <p>
            The KEM turns the recipient&apos;s public key into a one-time shared secret and a ciphertext only the recipient
            can open. This step does not touch your message.
          </p>
        ),
      },
      {
        id: `${k}-kdf`,
        icon: Cpu,
        title: "Derive the message key",
        timingMs: e.timing_ms.kdf,
        detail: `${e.kdf} with a random salt.`,
        explain: (
          <p>
            The raw KEM secret is not used directly as a cipher key. HKDF mixes in a random salt and a fixed context
            string (domain separation), so the same secret can never be reused for another purpose and the key is
            uniformly random.
          </p>
        ),
      },
      {
        id: `${k}-aead`,
        icon: Lock,
        title: "Encrypt and authenticate",
        timingMs: e.timing_ms.encrypt,
        bytes: base64ByteLength(e.fields.ciphertext_b64) + base64ByteLength(e.fields.tag_b64),
        detail: `${e.aead} with a 12-byte nonce.`,
        explain: (
          <p>
            AES-GCM encrypts the message and produces a tag. The nonce must never repeat under one key, which holds here
            because every message gets a fresh KEM secret. The tag lets the recipient detect any change to the package.
          </p>
        ),
      },
      {
        id: `${k}-total`,
        icon: PackageOpen,
        title: "Package assembled",
        timingMs: e.timing_ms.total,
        bytes: e.sizes.package,
        detail: `${formatBytes(e.sizes.overhead)} overhead for ${formatBytes(e.sizes.plaintext)} of plaintext.`,
      },
    );
  }
  if (enc.error) entries.push({ id: `enc-err-${errIds.enc}`, icon: Lock, title: "Encrypt message", status: "error", detail: "Encryption failed. See the message in step 2." });
  if (dec.running) entries.push({ id: "dec-run", icon: Unlock, title: "Decrypt package", status: "running" });
  if (dec.data) {
    const d = dec.data;
    const k = `dec-${pkgText.length}-${d.timing_ms.total}`;
    entries.push(
      {
        id: `${k}-decap`,
        icon: Unlock,
        title: "Decapsulate",
        timingMs: d.timing_ms.decapsulate,
        detail: "The private key recovered the shared secret from the KEM ciphertext.",
      },
      { id: `${k}-kdf`, icon: Cpu, title: "Derive the message key", timingMs: d.timing_ms.kdf, detail: "HKDF with the stored salt." },
      {
        id: `${k}-dec`,
        icon: ShieldCheck,
        title: "Decrypt and verify the tag",
        timingMs: d.timing_ms.decrypt,
        detail: "The AES-GCM tag matched, so the package is intact and was made for this key.",
      },
    );
  }
  if (dec.error) {
    entries.push({
      id: `dec-err-${errIds.dec}`,
      icon: ShieldX,
      title: "Decrypt package",
      status: "error",
      detail:
        isApiError(dec.error) && dec.error.code === "authentication_failed"
          ? "Authentication failed. Nothing was decrypted."
          : "Decryption failed. See the message in step 3.",
      explain:
        isApiError(dec.error) && dec.error.code === "authentication_failed" ? (
          <p>
            One generic error covers every authentication failure on purpose: a wrong key, a changed byte and a
            truncated package all look the same. Detailed errors would help an attacker probe the system.
          </p>
        ) : undefined,
    });
  }

  const e = enc.data;
  const segments: Segment[] = [];
  if (e) {
    const parts = {
      kem: e.sizes.kem_ciphertext,
      salt: base64ByteLength(e.fields.salt_b64),
      nonce: base64ByteLength(e.fields.nonce_b64),
      ct: base64ByteLength(e.fields.ciphertext_b64),
      tag: base64ByteLength(e.fields.tag_b64),
    };
    const rest = Math.max(e.sizes.package - Object.values(parts).reduce((a, b) => a + b, 0), 0);
    segments.push(
      { id: "header", label: "Header and metadata", bytes: rest, approx: true, description: "Format marker, version, algorithm ids, field lengths and the metadata record. Derived: package size minus the fields below." },
      { id: "kem", label: "KEM ciphertext", bytes: parts.kem, description: "What the recipient feeds to decapsulation to recompute the shared secret. This is most of the overhead for ML-KEM." },
      { id: "salt", label: "HKDF salt", bytes: parts.salt, description: "Random value mixed into key derivation. Not secret." },
      { id: "nonce", label: "AES-GCM nonce", bytes: parts.nonce, description: "Unique per encryption. Not secret, but must never repeat under the same key." },
      { id: "ct", label: "AES-GCM ciphertext", bytes: parts.ct, description: "Your message, encrypted. Same length as the plaintext, since GCM is a stream-style mode." },
      { id: "tag", label: "AES-GCM tag", bytes: parts.tag, description: "Authentication tag. If any byte of the package changes, verification fails." },
    );
  }

  const authFailed = isApiError(dec.error) && dec.error.code === "authentication_failed";

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <ProcessingNotice />
        <Button type="button" variant="outline" className="min-h-11" onClick={onClear}>
          <Eraser className="size-4" aria-hidden />
          Clear session
        </Button>
      </div>

      <Workbench
        left={
          <>
            {/* 1 --------------------------------------------------------- */}
            <StepPanel
              step={1}
              icon={KeyRound}
              title="Recipient generates a key pair"
              description="The recipient does this once and shares only the public key."
            >
              <div className="grid grid-cols-1 items-end gap-3 sm:grid-cols-[minmax(0,1fr)_auto]">
                <AlgorithmSelect options={options} value={alg} onValueChange={setAlg} label="Parameter set" description="Larger sets cost more bytes and time." />
                <RunButton onClick={generate} loading={kg.running} loadingLabel="Generating">
                  <Wand2 className="size-4" aria-hidden />
                  Generate key pair
                </RunButton>
              </div>
              <ErrorNote error={kg.error} title="Key generation failed" />
              <div aria-live="polite">
                {kg.data ? (
                  <motion.div
                    initial={reduce ? false : { opacity: 0, y: 8 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ duration: 0.24, ease: EASE }}
                    className="space-y-4"
                  >
                    <Inset>
                      <div className="mb-3 flex flex-wrap items-center gap-2">
                        <StatusPill tone="success">{kg.data.algorithm} key pair ready</StatusPill>
                        <TimingBadge ms={kg.data.timing_ms.keygen} label="keygen" />
                      </div>
                      <Facts
                        items={[
                          { label: "Public key", value: formatBytes(kg.data.sizes.public_key) },
                          { label: "Private key", value: formatBytes(kg.data.sizes.private_key) },
                          { label: "KEM ciphertext", value: formatBytes(kg.data.sizes.ciphertext) },
                          { label: "Shared secret", value: formatBytes(kg.data.sizes.shared_secret) },
                        ]}
                      />
                    </Inset>
                    <CryptoBlock label="Fingerprint (SHA-256 of the public key)" value={kg.data.fingerprint} format="hex" collapseAfterLines={0} />
                    <CryptoBlock label="Public key (PEM)" value={kg.data.public_key_pem} format="pem" filename={`${kg.data.algorithm.toLowerCase()}-public.pem`} />
                    <CryptoBlock
                      label="Private key (PEM)"
                      value={kg.data.private_key_pem}
                      format="pem"
                      secret
                      filename={`${kg.data.algorithm.toLowerCase()}-private.pem`}
                    />
                    <p className="text-sm text-warning">
                      Downloading the private key saves unencrypted secret material to disk. Do it only for this lab, and
                      delete the file afterwards.
                    </p>
                  </motion.div>
                ) : null}
              </div>
              <ExplainPanel title="Why the public key must be authenticated">
                <p>
                  Encrypting to a public key only protects the message if that key really belongs to the recipient. If an
                  attacker swaps in their own key, the message is perfectly encrypted to the attacker. Compare the
                  fingerprint with the recipient over a channel you trust before sending anything sensitive.
                </p>
              </ExplainPanel>
            </StepPanel>

            {/* 2 --------------------------------------------------------- */}
            <StepPanel
              step={2}
              icon={Lock}
              title="Sender encrypts a message"
              description="The sender needs only the recipient's public key."
            >
              <PemField
                label="Recipient public key"
                expect="public"
                value={pubPem}
                onChange={setPubPem}
                sessionKeys={keys.kemKeys}
                error={encProblems.pub}
                hint="Prefilled from step 1. Paste or import a different key to encrypt to someone else."
              />
              <TextField
                label="Message"
                value={message}
                onChange={setMessage}
                error={encProblems.msg}
                counter={`${formatInt([...message].length)} characters, ${formatInt(msgBytes)} of ${formatInt(maxBytes)} bytes`}
                hint="Text is encrypted as UTF-8."
              />
              <RunButton onClick={encrypt} loading={enc.running} loadingLabel="Encrypting">
                <Lock className="size-4" aria-hidden />
                Encrypt message
              </RunButton>
              <ErrorNote error={enc.error} title="Encryption failed" />
              <div aria-live="polite">
                {e ? (
                  <motion.div
                    initial={reduce ? false : { opacity: 0, y: 8 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ duration: 0.24, ease: EASE }}
                    className="space-y-4"
                  >
                    <Inset className="space-y-4">
                      <div className="flex flex-wrap items-center gap-2">
                        <StatusPill tone="success">Encrypted</StatusPill>
                        <SizeBadge bytes={e.sizes.package} label="package" />
                        <TimingBadge ms={e.timing_ms.total} label="total" />
                      </div>
                      <Facts
                        items={[
                          { label: "KEM", value: e.algorithm },
                          { label: "Key derivation", value: e.kdf },
                          { label: "Cipher", value: e.aead },
                          { label: "Overhead", value: formatBytes(e.sizes.overhead) },
                        ]}
                      />
                      <SegmentStrip segments={segments} ariaLabel="Package breakdown by field" />
                    </Inset>
                    <CryptoBlock label="Armored package" value={e.armored} format="text" filename="message.lzmsg.txt" collapseAfterLines={5} />
                  </motion.div>
                ) : null}
              </div>
              <ExplainPanel title="Why the package is much larger than the message">
                <p>
                  ML-KEM adds a KEM ciphertext of about a kilobyte to every package, whatever the message length.
                  The AES-GCM part adds only a nonce and a 16-byte tag. That fixed cost is the price of post-quantum key
                  establishment, and it is why this scheme suits files and messages better than tiny packets.
                </p>
              </ExplainPanel>
            </StepPanel>

            {/* 3 --------------------------------------------------------- */}
            <StepPanel step={3} icon={Unlock} title="Recipient decrypts" description="Needs the private key and the package.">
              <PemField
                label="Recipient private key"
                expect="private"
                value={priv}
                onChange={setPriv}
                sessionKeys={keys.kemKeys}
                secret
                error={decProblems.priv}
                hint="Blurred until you reveal or edit it."
              />
              <TextField
                label="Encrypted package"
                value={pkgText}
                onChange={setPkgText}
                error={decProblems.pkg}
                mono
                rows={5}
                hint="Armored text or base64. Filled in after step 2."
              />
              <div className="rounded-2xl border border-border/60 bg-surface-2 p-4">
                <div className="flex min-h-11 items-center gap-3">
                  <Switch id={tamperId} checked={tamper} onCheckedChange={setTamper} />
                  <Label htmlFor={tamperId}>Tamper: flip one bit of the package before decrypting</Label>
                </div>
                <p className="mt-1 text-sm text-muted-foreground">
                  Changes one bit of the last byte only for this request. Your package text stays as it is.
                </p>
              </div>
              <RunButton onClick={decrypt} loading={dec.running} loadingLabel="Decrypting">
                <Unlock className="size-4" aria-hidden />
                {tamper ? "Decrypt tampered package" : "Decrypt"}
              </RunButton>
              <div aria-live="polite" className="space-y-3">
                {dec.data ? (
                  <motion.div
                    initial={reduce ? false : { opacity: 0, y: 8 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ duration: 0.24, ease: EASE }}
                    className="rounded-2xl border border-success/40 bg-success/8 p-4"
                  >
                    <div className="mb-2 flex flex-wrap items-center gap-2">
                      <StatusPill tone="success" icon={ShieldCheck}>Authenticated</StatusPill>
                      <TimingBadge ms={dec.data.timing_ms.total} label="total" />
                    </div>
                    <p className="text-sm text-muted-foreground">Decrypted message</p>
                    <p className="mt-1 font-medium break-words whitespace-pre-wrap">{dec.data.plaintext}</p>
                  </motion.div>
                ) : null}
                {dec.error ? (
                  <>
                    <ErrorNote
                      error={dec.error}
                      title={authFailed ? "Could not authenticate the package" : "Decryption failed"}
                    />
                    {authFailed && tampered ? (
                      <p className="text-sm text-muted-foreground">
                        This is the expected result: you changed byte {formatInt(tampered.index)} of{" "}
                        {formatInt(tampered.total)}, so the AES-GCM tag no longer matched.
                      </p>
                    ) : null}
                  </>
                ) : null}
              </div>
              <ExplainPanel title="Tampering, authentication and implicit rejection">
                <p>
                  AES-GCM authenticates the whole package. Change any byte and the tag check fails, so the engine returns
                  one generic authentication error and no plaintext.
                </p>
                <p>
                  If you change the KEM ciphertext instead, ML-KEM does not report an error. Implicit rejection makes
                  decapsulation return a different pseudo-random secret. That secret derives a different AES key, and the
                  failure then appears at the tag check. Try it in step 4, where you can compare the two secret
                  fingerprints directly.
                </p>
              </ExplainPanel>
            </StepPanel>

            <KemOnlyPanel publicKeyPem={pubPem} privateKeyPem={priv} revealAllowed={caps.data?.features.reveal_secrets ?? false} />
          </>
        }
        right={<TracePanel entries={entries} label="Encryption steps" />}
      />
    </div>
  );
}
