"use client";

import { motion } from "motion/react";
import { BarChart3, FileDown, FileJson, PenLine, ShieldCheck, ShieldX, Wand2 } from "lucide-react";
import { useState } from "react";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { AlgorithmSelect } from "@/components/lz/AlgorithmSelect";
import { CryptoBlock, DownloadButton } from "@/components/lz/CryptoBlock";
import { ExplainPanel } from "@/components/lz/ExplainPanel";
import { FileDropzone } from "@/components/lz/FileDropzone";
import { Inset } from "@/components/lz/Panel";
import { ProcessingNotice } from "@/components/lz/states";
import { SizeBadge, StatusPill, TimingBadge } from "@/components/lz/badges";
import { EASE, SPRING, useReduced } from "@/components/lz/motion";
import { api } from "@/lib/api/client";
import { useCapabilities } from "@/lib/api/hooks";
import type {
  SignResponse,
  SignatureFile,
  SignatureKeygenResponse,
  SignatureVerificationReportRequest,
  VerifyResponse,
} from "@/lib/api/types";
import { saveBlob } from "@/lib/download";
import { formatBytes } from "@/lib/format";
import { useLabKeys } from "@/lib/lab-keys";
import { CompareCharts } from "./CompareCharts";
import { ErrorNote } from "./errors";
import { postFormJson, postJsonBlob, stripExtension } from "./http";
import { ModeToggle } from "./ModeToggle";
import { useDefaultAlgorithm } from "@/components/assess/use-api";
import { SIGNATURE_OPTIONS } from "./signatureOptions";
import { TamperDemo } from "./TamperDemo";
import {
  Facts,
  PemField,
  RunButton,
  StepPanel,
  TextField,
  TracePanel,
  Workbench,
  useRunner,
  type TraceEntry,
} from "./ui";

type InputMode = "message" | "document";
const MODES: { value: InputMode; label: string }[] = [
  { value: "message", label: "Message" },
  { value: "document", label: "Document" },
];

interface VerifyPrefill {
  seq: number;
  mode?: InputMode;
  message?: string;
  file?: File | null;
  signatureFile?: File | null;
  publicKeyPem?: string;
}

const SIGNATURE_VALUES = SIGNATURE_OPTIONS.map((o) => o.value);

/* ================================================================ */
/* Sign                                                              */
/* ================================================================ */

function SignTab({ maxFileBytes, onVerify }: { maxFileBytes: number; onVerify: (p: VerifyPrefill) => void }) {
  const keys = useLabKeys();
  const [alg, setAlg] = useDefaultAlgorithm("default_signature", SIGNATURE_VALUES, "ML-DSA-65");
  const [priv, setPriv] = useState("");
  const [pubOfPriv, setPubOfPriv] = useState("");
  const [mode, setMode] = useState<InputMode>("message");
  const [message, setMessage] = useState("I approve release 2.4.0 of the LatticeZero lab.");
  const [file, setFile] = useState<File | null>(null);
  const [problems, setProblems] = useState<{ key?: string; input?: string }>({});
  const [signedInput, setSignedInput] = useState<{ mode: InputMode; message: string; file: File | null } | null>(null);
  const kg = useRunner<SignatureKeygenResponse>();
  const sign = useRunner<SignResponse>();

  const generate = async () => {
    const res = await kg.run(() => api.post<SignatureKeygenResponse>("/signatures/keygen", { algorithm: alg }));
    if (!res) return;
    keys.addKey({
      kind: "signature",
      algorithm: res.algorithm,
      publicKeyPem: res.public_key_pem,
      privateKeyPem: res.private_key_pem,
      fingerprint: res.fingerprint,
    });
    setPriv(res.private_key_pem);
    setPubOfPriv(res.public_key_pem);
    sign.reset();
  };

  const run = async () => {
    const p: { key?: string; input?: string } = {};
    if (!priv.trim()) p.key = "Add a signing (private) key: generate one above, paste it, or import a .pem file.";
    if (mode === "message" && !message) p.input = "Enter the message to sign.";
    if (mode === "document" && !file) p.input = "Choose the document to sign.";
    setProblems(p);
    if (p.key || p.input) return;
    const snapshot = { mode, message, file };
    const res = await sign.run(async () => {
      if (mode === "message") return api.post<SignResponse>("/signatures/sign", { private_key_pem: priv.trim(), message });
      const form = new FormData();
      form.append("file", file as File);
      form.append("private_key_pem", priv.trim());
      return postFormJson<SignResponse>("/signatures/sign", form);
    });
    if (res) setSignedInput(snapshot);
  };

  const entries: TraceEntry[] = [];
  if (kg.running) entries.push({ id: "kg-run", icon: Wand2, title: "Generate signing key", status: "running" });
  if (kg.data) {
    entries.push({
      id: `kg-${kg.data.fingerprint}`,
      icon: Wand2,
      title: `Generate ${kg.data.algorithm} key pair`,
      timingMs: kg.data.timing_ms.keygen,
      bytes: kg.data.sizes.public_key,
      detail: <span className="font-mono text-xs">fingerprint {kg.data.fingerprint.slice(0, 16)}…</span>,
    });
  }
  if (sign.running) entries.push({ id: "sign-run", icon: PenLine, title: "Sign", status: "running" });
  if (sign.data) {
    entries.push({
      id: `sign-${sign.data.message_sha256}-${sign.data.timing_ms.sign}`,
      icon: PenLine,
      title: `Sign with ${sign.data.algorithm}`,
      timingMs: sign.data.timing_ms.sign,
      bytes: sign.data.sizes.signature,
      detail: `Signed ${formatBytes(sign.data.sizes.message)}.`,
      explain: (
        <p>
          The engine hashed the input and signed it with your private key. Anyone with the matching public key can check
          the signature, but only the private key holder could have made it.
        </p>
      ),
    });
  }

  const s = sign.data;
  const base = signedInput?.mode === "document" && signedInput.file ? stripExtension(signedInput.file.name) : "message";

  return (
    <Workbench
      left={
        <>
          <StepPanel step={1} icon={Wand2} title="Signing key" description="Generate a key pair here, or bring your own private key.">
            <div className="grid grid-cols-1 items-end gap-3 sm:grid-cols-[minmax(0,1fr)_auto]">
              <AlgorithmSelect
                options={SIGNATURE_OPTIONS}
                value={alg}
                onValueChange={setAlg}
                label="Algorithm"
                description="For SLH-DSA, s means small signature and slow signing; f means fast signing and a large signature."
              />
              <RunButton onClick={generate} loading={kg.running} loadingLabel="Generating">
                <Wand2 className="size-4" aria-hidden />
                Generate key
              </RunButton>
            </div>
            <ErrorNote error={kg.error} title="Key generation failed" />
            {kg.data ? (
              <Inset className="space-y-3" aria-live="polite">
                <div className="flex flex-wrap items-center gap-2">
                  <StatusPill tone="success">{kg.data.algorithm} key pair ready</StatusPill>
                  <TimingBadge ms={kg.data.timing_ms.keygen} label="keygen" />
                </div>
                <Facts
                  items={[
                    { label: "Public key", value: formatBytes(kg.data.sizes.public_key) },
                    { label: "Private key", value: formatBytes(kg.data.sizes.private_key) },
                    { label: "Signature", value: formatBytes(kg.data.sizes.signature) },
                  ]}
                />
                <CryptoBlock label="Public key (PEM)" value={kg.data.public_key_pem} format="pem" filename={`${kg.data.algorithm.toLowerCase()}-public.pem`} />
              </Inset>
            ) : null}
            <PemField
              label="Signing key (private)"
              expect="private"
              value={priv}
              onChange={(v) => {
                setPriv(v);
                if (v !== pubOfPriv) setPubOfPriv("");
              }}
              sessionKeys={keys.signatureKeys}
              secret
              error={problems.key}
              hint="Blurred until you reveal or edit it."
            />
          </StepPanel>

          <StepPanel step={2} icon={PenLine} title="Sign" description="A signature covers exactly the bytes you give it.">
            <ModeToggle label="What to sign" value={mode} onChange={setMode} options={MODES} />
            {mode === "message" ? (
              <TextField label="Message" value={message} onChange={setMessage} error={problems.input} />
            ) : (
              <div className="space-y-2">
                <FileDropzone
                  maxBytes={maxFileBytes}
                  label="Choose a document to sign"
                  onFiles={(f) => setFile(f[0] ?? null)}
                  files={file ? [{ file }] : undefined}
                  onRemove={() => setFile(null)}
                />
                {problems.input ? (
                  <p role="alert" className="text-sm text-danger">
                    {problems.input}
                  </p>
                ) : null}
              </div>
            )}
            <RunButton onClick={run} loading={sign.running} loadingLabel="Signing">
              <PenLine className="size-4" aria-hidden />
              Sign {mode === "message" ? "message" : "document"}
            </RunButton>
            <ErrorNote error={sign.error} title="Signing failed" />
            <div aria-live="polite">
              {s ? (
                <SignResult
                  result={s}
                  baseName={base}
                  onVerify={() =>
                    onVerify({
                      seq: Date.now(),
                      mode: signedInput?.mode ?? "message",
                      message: signedInput?.mode === "message" ? signedInput.message : "",
                      file: signedInput?.file ?? null,
                      signatureFile: new File([JSON.stringify(s.signature_file)], `${base}.lzsig`, { type: "application/json" }),
                      publicKeyPem: pubOfPriv,
                    })
                  }
                />
              ) : null}
            </div>
          </StepPanel>
        </>
      }
      right={<TracePanel entries={entries} label="Signing steps" />}
    />
  );
}

function SignResult({ result, baseName, onVerify }: { result: SignResponse; baseName: string; onVerify: () => void }) {
  const reduce = useReduced();
  return (
    <motion.div
      initial={reduce ? false : { opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.24, ease: EASE }}
      className="space-y-4"
    >
      <Inset className="space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <StatusPill tone="success">Signed</StatusPill>
          <SizeBadge bytes={result.sizes.signature} label="signature" />
          <TimingBadge ms={result.timing_ms.sign} label="sign" />
        </div>
        <Facts
          items={[
            { label: "Algorithm", value: result.algorithm },
            { label: "Signed bytes", value: formatBytes(result.sizes.message) },
            { label: "Signature", value: formatBytes(result.sizes.signature) },
          ]}
        />
      </Inset>
      <CryptoBlock label="Signature (base64)" value={result.signature_b64} format="base64" collapseAfterLines={4} />
      <CryptoBlock label="SHA-256 of the signed bytes" value={result.message_sha256} format="hex" collapseAfterLines={0} />
      <div className="flex flex-wrap gap-3">
        <DownloadButton
          variant="default"
          size="lg"
          className="min-h-11"
          label="Download .lzsig"
          filename={`${baseName}.lzsig`}
          data={JSON.stringify(result.signature_file, null, 2)}
          mime="application/json"
        />
        <RunButton variant="outline" onClick={onVerify}>
          <ShieldCheck className="size-4" aria-hidden />
          Verify this signature
        </RunButton>
      </div>
    </motion.div>
  );
}

/* ================================================================ */
/* Verify                                                            */
/* ================================================================ */

type SigSource = "file" | "base64";

function VerifyTab({ maxFileBytes, prefill }: { maxFileBytes: number; prefill: VerifyPrefill }) {
  const keys = useLabKeys();
  const reduce = useReduced();
  const [mode, setMode] = useState<InputMode>(prefill.mode ?? "message");
  const [pub, setPub] = useState(prefill.publicKeyPem ?? "");
  const [message, setMessage] = useState(prefill.message ?? "");
  const [doc, setDoc] = useState<File | null>(prefill.file ?? null);
  const [source, setSource] = useState<SigSource>("file");
  const [sigFile, setSigFile] = useState<File | null>(prefill.signatureFile ?? null);
  const [sigB64, setSigB64] = useState("");
  const [problems, setProblems] = useState<{ key?: string; input?: string; sig?: string }>({});
  const verify = useRunner<VerifyResponse>();
  const report = useRunner<true>();
  const [verifiedName, setVerifiedName] = useState<string | undefined>();
  const effectiveSource: SigSource = mode === "document" ? "file" : source;

  const run = async () => {
    const p: { key?: string; input?: string; sig?: string } = {};
    if (!pub.trim()) p.key = "Add the signer's public key.";
    if (mode === "message" && !message) p.input = "Enter the message that was signed.";
    if (mode === "document" && !doc) p.input = "Choose the document that was signed.";
    if (effectiveSource === "file" && !sigFile) p.sig = "Choose the .lzsig signature file.";
    if (effectiveSource === "base64" && !sigB64.trim()) p.sig = "Paste the base64 signature.";
    setProblems(p);
    if (p.key || p.input || p.sig) return;
    report.reset();
    setVerifiedName(mode === "document" ? doc?.name : undefined);
    await verify.run(async () => {
      if (mode === "document") {
        const form = new FormData();
        form.append("file", doc as File);
        form.append("signature", sigFile as File);
        form.append("public_key_pem", pub.trim());
        return postFormJson<VerifyResponse>("/signatures/verify", form);
      }
      if (effectiveSource === "file") {
        let signature_file: SignatureFile;
        try {
          signature_file = JSON.parse(await (sigFile as File).text()) as SignatureFile;
        } catch {
          throw new Error("The signature file is not valid JSON. Choose a .lzsig file made by this app.");
        }
        return api.post<VerifyResponse>("/signatures/verify", { public_key_pem: pub.trim(), message, signature_file });
      }
      return api.post<VerifyResponse>("/signatures/verify", { public_key_pem: pub.trim(), message, signature_b64: sigB64.trim() });
    });
  };

  const v = verify.data;
  // The server signs its own result; the report is built from that, never from client-side fields.
  const exportBody: SignatureVerificationReportRequest | null = v ? { attestation: v.attestation, file_name: verifiedName } : null;

  const exportPdf = async () => {
    if (!exportBody) return;
    await report.run(async () => {
      const { blob, filename } = await postJsonBlob("/reports/signature-verification", exportBody);
      saveBlob(blob, filename ?? "signature-verification.pdf");
      return true as const;
    });
  };

  const entries: TraceEntry[] = [];
  if (verify.running) entries.push({ id: "v-run", icon: ShieldCheck, title: "Verify signature", status: "running" });
  if (v) {
    entries.push({
      id: `v-${v.message_sha256}-${v.timing_ms.verify}-${v.valid}`,
      icon: v.valid ? ShieldCheck : ShieldX,
      title: v.valid ? "Signature is valid" : "Signature is invalid",
      status: v.valid ? "done" : "error",
      timingMs: v.timing_ms.verify,
      detail: v.valid ? `Checked with ${v.algorithm}.` : (v.reason ?? "The signature does not match."),
      explain: (
        <p>
          Verification recomputes the hash of the input and checks the signature against the public key. A changed
          input, a different key or a damaged signature all fail the same check. Invalid is a normal result, not an error.
        </p>
      ),
    });
  }

  return (
    <Workbench
      left={
        <>
          <StepPanel step={1} icon={ShieldCheck} title="What was signed" description="Give the exact message or file that was signed.">
            <ModeToggle label="What to verify" value={mode} onChange={setMode} options={MODES} />
            {mode === "message" ? (
              <TextField label="Message" value={message} onChange={setMessage} error={problems.input} />
            ) : (
              <div className="space-y-2">
                <FileDropzone
                  maxBytes={maxFileBytes}
                  label="Choose the signed document"
                  onFiles={(f) => setDoc(f[0] ?? null)}
                  files={doc ? [{ file: doc }] : undefined}
                  onRemove={() => setDoc(null)}
                />
                {problems.input ? (
                  <p role="alert" className="text-sm text-danger">
                    {problems.input}
                  </p>
                ) : null}
              </div>
            )}
          </StepPanel>

          <StepPanel step={2} icon={PenLine} title="Signature and public key">
            {mode === "message" ? (
              <ModeToggle
                label="Signature format"
                value={source}
                onChange={setSource}
                options={[
                  { value: "file", label: ".lzsig file" },
                  { value: "base64", label: "Base64" },
                ]}
              />
            ) : (
              <p className="text-sm text-muted-foreground">Documents are verified against a .lzsig file.</p>
            )}
            {effectiveSource === "file" ? (
              <div className="space-y-2">
                <FileDropzone
                  accept=".lzsig,.json"
                  label="Choose the .lzsig file"
                  onFiles={(f) => setSigFile(f[0] ?? null)}
                  files={sigFile ? [{ file: sigFile }] : undefined}
                  onRemove={() => setSigFile(null)}
                />
                {problems.sig ? (
                  <p role="alert" className="text-sm text-danger">
                    {problems.sig}
                  </p>
                ) : null}
              </div>
            ) : (
              <TextField label="Signature (base64)" value={sigB64} onChange={setSigB64} error={problems.sig} mono rows={4} />
            )}
            <PemField
              label="Signer's public key"
              expect="public"
              value={pub}
              onChange={setPub}
              sessionKeys={keys.signatureKeys}
              error={problems.key}
              hint="A valid signature only proves the holder of this key signed. Confirm the key belongs to the person you expect."
            />
            <RunButton onClick={run} loading={verify.running} loadingLabel="Verifying">
              <ShieldCheck className="size-4" aria-hidden />
              Verify signature
            </RunButton>
            <ErrorNote error={verify.error} title="Could not verify" />
            <div aria-live="polite">
              {v ? (
                <motion.div
                  initial={reduce ? false : { opacity: 0, y: 8 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ duration: 0.24, ease: EASE }}
                  className={
                    v.valid
                      ? "space-y-4 rounded-2xl border border-success/40 bg-success/8 p-5"
                      : "space-y-4 rounded-2xl border border-danger/40 bg-danger/8 p-5"
                  }
                >
                  <div className="flex items-center gap-4">
                    <motion.span
                      initial={reduce ? false : { scale: 0.4, opacity: 0 }}
                      animate={reduce || v.valid ? { scale: 1, opacity: 1, x: 0 } : { scale: 1, opacity: 1, x: [0, -8, 8, -5, 5, 0] }}
                      transition={v.valid || reduce ? SPRING : { duration: 0.5 }}
                      className={
                        v.valid
                          ? "grid size-14 shrink-0 place-items-center rounded-full bg-success/15 text-success"
                          : "grid size-14 shrink-0 place-items-center rounded-full bg-danger/15 text-danger"
                      }
                    >
                      {v.valid ? <ShieldCheck className="size-7" aria-hidden /> : <ShieldX className="size-7" aria-hidden />}
                    </motion.span>
                    <div className="min-w-0">
                      <p className="font-display text-2xl leading-tight font-semibold">{v.valid ? "Signature valid" : "Signature invalid"}</p>
                      <p className="text-sm text-muted-foreground">
                        {v.valid
                          ? "The input is unchanged and was signed by the holder of this key."
                          : (v.reason ?? "The signature does not match this input and key.")}
                      </p>
                    </div>
                  </div>
                  <Facts
                    items={[
                      { label: "Algorithm", value: v.algorithm },
                      { label: "Verify time", value: <TimingBadge ms={v.timing_ms.verify} />, mono: false },
                      { label: "Key fingerprint", value: `${v.public_key_fingerprint.slice(0, 16)}…` },
                      { label: "Input SHA-256", value: `${v.message_sha256.slice(0, 16)}…` },
                    ]}
                  />
                  <div className="flex flex-wrap gap-3">
                    <DownloadButton
                      variant="outline"
                      size="lg"
                      className="min-h-11"
                      label="Export JSON"
                      filename="signature-verification.json"
                      mime="application/json"
                      data={JSON.stringify({ ...exportBody, verified_at: new Date().toISOString() }, null, 2)}
                    />
                    <RunButton variant="outline" onClick={exportPdf} loading={report.running} loadingLabel="Building PDF">
                      <FileDown className="size-4" aria-hidden />
                      Export PDF
                    </RunButton>
                  </div>
                  <ErrorNote error={report.error} title="Could not build the PDF" />
                </motion.div>
              ) : null}
            </div>
          </StepPanel>
        </>
      }
      right={<TracePanel entries={entries} label="Verification steps" />}
    />
  );
}

/* ================================================================ */

export function SignaturesWorkbench() {
  const caps = useCapabilities();
  const max = caps.data?.limits.max_file_bytes ?? 26_214_400;
  const [tab, setTab] = useState("sign");
  const [prefill, setPrefill] = useState<VerifyPrefill>({ seq: 0 });

  return (
    <div className="space-y-6">
      <ProcessingNotice />
      <ExplainPanel title="What a digital signature proves">
        <p>
          A signature gives integrity (the bytes are exactly what was signed) and proof of possession (whoever signed
          held the private key). It does not hide the content, so it is not confidentiality. It also does not prove who the
          key owner is in the legal sense: that needs a trusted way to bind the public key to a person or organisation.
        </p>
      </ExplainPanel>
      <Tabs value={tab} onValueChange={setTab} className="gap-5">
        <TabsList className="grid min-h-11 group-data-horizontal/tabs:h-auto w-full grid-cols-2 gap-1 sm:inline-flex sm:w-fit">
          <TabsTrigger value="sign" className="min-h-10 px-4">
            <PenLine aria-hidden />
            Sign
          </TabsTrigger>
          <TabsTrigger value="verify" className="min-h-10 px-4">
            <ShieldCheck aria-hidden />
            Verify
          </TabsTrigger>
          <TabsTrigger value="tamper" className="min-h-10 px-4">
            <FileJson aria-hidden />
            Tamper demo
          </TabsTrigger>
          <TabsTrigger value="compare" className="min-h-10 px-4">
            <BarChart3 aria-hidden />
            Compare
          </TabsTrigger>
        </TabsList>
        <TabsContent value="sign" forceMount className="data-[state=inactive]:hidden">
          <SignTab
            maxFileBytes={max}
            onVerify={(p) => {
              setPrefill(p);
              setTab("verify");
            }}
          />
        </TabsContent>
        <TabsContent value="verify" forceMount className="data-[state=inactive]:hidden">
          <VerifyTab key={prefill.seq} maxFileBytes={max} prefill={prefill} />
        </TabsContent>
        <TabsContent value="tamper" forceMount className="data-[state=inactive]:hidden">
          <TamperDemo />
        </TabsContent>
        <TabsContent value="compare" forceMount className="data-[state=inactive]:hidden">
          <CompareCharts />
        </TabsContent>
      </Tabs>
    </div>
  );
}
