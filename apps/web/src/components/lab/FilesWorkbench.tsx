"use client";

import { FileLock2, FileSearch, FileUp, Lock, Trash2, Unlock } from "lucide-react";
import { useCallback, useState } from "react";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ExplainPanel } from "@/components/lz/ExplainPanel";
import { FileDropzone } from "@/components/lz/FileDropzone";
import { ProcessingNotice } from "@/components/lz/states";
import { useCapabilities } from "@/lib/api/hooks";
import type { FileDecryptResult, FileEncryptResult, FileInspectResponse } from "@/lib/api/types";
import { useLabKeys } from "@/lib/lab-keys";
import { ByteMap } from "./ByteMap";
import { ErrorNote } from "./errors";
import { JobRow, useFileJobs, type Job } from "./fileJobs";
import { postFormJson } from "./http";
import { PemField, RunButton, StepPanel, TracePanel, Workbench, useRunner, type TraceEntry } from "./ui";

const DEFAULT_MAX = 26_214_400;

function traceFor(job: Job<FileEncryptResult | FileDecryptResult> | undefined, kind: "encrypt" | "decrypt"): TraceEntry[] {
  if (!job?.result) return [];
  const t = job.result.timing_ms;
  const k = `${job.id}`;
  if (kind === "encrypt") {
    const r = job.result as FileEncryptResult;
    return [
      {
        id: `${k}-encap`,
        icon: Lock,
        title: "Encapsulate",
        timingMs: (t as FileEncryptResult["timing_ms"]).encapsulate,
        detail: `${r.algorithm} produced the one-time file key material.`,
        explain: <p>The recipient&apos;s public key is used to create a fresh shared secret and the KEM ciphertext stored in the file header.</p>,
      },
      {
        id: `${k}-kdf`,
        icon: Lock,
        title: "Derive the file key",
        timingMs: (t as FileEncryptResult["timing_ms"]).kdf,
        detail: "HKDF with a random salt.",
        explain: <p>HKDF turns the shared secret into an AES-256 key. Domain separation keeps this key tied to the .lzero format.</p>,
      },
      {
        id: `${k}-enc`,
        icon: FileLock2,
        title: "Encrypt the file",
        timingMs: (t as FileEncryptResult["timing_ms"]).encrypt,
        bytes: r.package_size,
        detail: `${r.original_name} became a ${r.package_size.toLocaleString("en-US")} byte package.`,
        explain: <p>AES-256-GCM encrypts the contents and the original file name, then appends an authentication tag.</p>,
      },
      { id: `${k}-total`, icon: FileLock2, title: "Package written", timingMs: t.total, detail: "Total time spent in the engine for this file." },
    ];
  }
  const r = job.result as FileDecryptResult;
  const d = t as FileDecryptResult["timing_ms"];
  return [
    { id: `${k}-decap`, icon: Unlock, title: "Decapsulate", timingMs: d.decapsulate, detail: "The private key recovered the shared secret." },
    { id: `${k}-kdf`, icon: Unlock, title: "Derive the file key", timingMs: d.kdf, detail: "HKDF with the salt from the header." },
    {
      id: `${k}-dec`,
      icon: FileLock2,
      title: "Decrypt and verify",
      timingMs: d.decrypt,
      bytes: r.original_size,
      detail: "The authentication tag matched, so the file is intact.",
      explain: <p>The file name shown for the download comes from the authenticated metadata and is sanitised by the engine, never from this page.</p>,
    },
    { id: `${k}-total`, icon: Unlock, title: "File restored", timingMs: d.total },
  ];
}

function JobList({
  jobs,
  kind,
  onCancel,
  onRemove,
}: {
  jobs: Job<FileEncryptResult | FileDecryptResult>[];
  kind: "encrypt" | "decrypt";
  onCancel: (id: string) => void;
  onRemove: (id: string) => void;
}) {
  if (jobs.length === 0) return null;
  return (
    <ul className="space-y-3" aria-label={kind === "encrypt" ? "Files to encrypt" : "Files to decrypt"}>
      {jobs.map((j) => (
        <JobRow key={j.id} job={j} kind={kind} onCancel={onCancel} onRemove={onRemove} />
      ))}
    </ul>
  );
}

function EncryptTab({ maxBytes }: { maxBytes: number }) {
  const keys = useLabKeys();
  const [pub, setPub] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const build = useCallback(
    (file: File) => {
      const f = new FormData();
      f.append("file", file);
      f.append("public_key_pem", pub.trim());
      return f;
    },
    [pub],
  );
  const q = useFileJobs<FileEncryptResult>("/files/encrypt", build);
  const last = [...q.jobs].reverse().find((j) => j.status === "done");

  const run = () => {
    if (!pub.trim()) {
      setProblem("Add the recipient's public key first. Generate one on the PQC encryption page, paste it, or import a .pem file.");
      return;
    }
    setProblem(null);
    void q.start();
  };

  return (
    <Workbench
      left={
        <StepPanel icon={FileLock2} title="Encrypt files" description="Each file becomes its own .lzero package, encrypted to the recipient's public key.">
          <PemField
            label="Recipient public key"
            expect="public"
            value={pub}
            onChange={setPub}
            sessionKeys={keys.kemKeys}
            error={problem}
            hint="The detected algorithm and fingerprint appear below the box. Compare the fingerprint with the recipient before you send files."
          />
          <FileDropzone
            multiple
            maxBytes={maxBytes}
            label="Choose files to encrypt"
            onFiles={q.add}
            disabled={q.running}
          />
          <JobList jobs={q.jobs as Job<FileEncryptResult | FileDecryptResult>[]} kind="encrypt" onCancel={q.cancel} onRemove={q.remove} />
          <div className="flex flex-wrap gap-3">
            <RunButton onClick={run} loading={q.running} loadingLabel="Encrypting" disabled={q.queued === 0}>
              <Lock className="size-4" aria-hidden />
              {q.queued > 1 ? `Encrypt ${q.queued} files` : "Encrypt file"}
            </RunButton>
            {q.jobs.length > 0 ? (
              <Button type="button" variant="outline" size="lg" className="min-h-11" onClick={q.clear}>
                <Trash2 className="size-4" aria-hidden />
                Clear list
              </Button>
            ) : null}
          </div>
          <ExplainPanel title="What gets encrypted, and what does not">
            <p>
              The file contents are encrypted with AES-256-GCM under a key derived from an ML-KEM shared secret. The
              package header (algorithm ids, sizes, salt, nonce) is readable by anyone, so file size is not hidden.
            </p>
            <p>Uploads use a progress bar you can cancel. A cancelled file is dropped and nothing is saved.</p>
          </ExplainPanel>
        </StepPanel>
      }
      right={<TracePanel entries={traceFor(last as Job<FileEncryptResult | FileDecryptResult> | undefined, "encrypt")} title="Latest file trace" label="File encryption steps" emptyText="Encrypt a file and the engine's real step timings appear here." />}
    />
  );
}

function DecryptTab({ maxBytes }: { maxBytes: number }) {
  const keys = useLabKeys();
  const [priv, setPriv] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const build = useCallback(
    (file: File) => {
      const f = new FormData();
      f.append("file", file);
      f.append("private_key_pem", priv.trim());
      return f;
    },
    [priv],
  );
  const q = useFileJobs<FileDecryptResult>("/files/decrypt", build);
  const last = [...q.jobs].reverse().find((j) => j.status === "done");

  const run = () => {
    if (!priv.trim()) {
      setProblem("Add the recipient's private key first.");
      return;
    }
    setProblem(null);
    void q.start();
  };

  return (
    <Workbench
      left={
        <StepPanel icon={Unlock} title="Decrypt files" description="The original file name and contents come back only if the tag verifies.">
          <PemField
            label="Recipient private key"
            expect="private"
            value={priv}
            onChange={setPriv}
            sessionKeys={keys.kemKeys}
            secret
            error={problem}
            hint="Blurred until you reveal or edit it. The key is sent to the local engine for this request only."
          />
          <FileDropzone
            multiple
            maxBytes={maxBytes + 4096}
            accept=".lzero"
            label="Choose .lzero files"
            description="Encrypted packages made by this app."
            onFiles={q.add}
            disabled={q.running}
          />
          <JobList jobs={q.jobs as Job<FileEncryptResult | FileDecryptResult>[]} kind="decrypt" onCancel={q.cancel} onRemove={q.remove} />
          <div className="flex flex-wrap gap-3">
            <RunButton onClick={run} loading={q.running} loadingLabel="Decrypting" disabled={q.queued === 0}>
              <Unlock className="size-4" aria-hidden />
              {q.queued > 1 ? `Decrypt ${q.queued} files` : "Decrypt file"}
            </RunButton>
            {q.jobs.length > 0 ? (
              <Button type="button" variant="outline" size="lg" className="min-h-11" onClick={q.clear}>
                <Trash2 className="size-4" aria-hidden />
                Clear list
              </Button>
            ) : null}
          </div>
          <ExplainPanel title="When decryption fails">
            <p>
              A wrong key, a changed byte and a truncated file all produce the same authentication error. That is
              deliberate. Check that the private key belongs to the public key used to encrypt, and that the file was
              not edited or cut short.
            </p>
          </ExplainPanel>
        </StepPanel>
      }
      right={<TracePanel entries={traceFor(last as Job<FileEncryptResult | FileDecryptResult> | undefined, "decrypt")} title="Latest file trace" label="File decryption steps" emptyText="Decrypt a file and the engine's real step timings appear here." />}
    />
  );
}

function InspectTab() {
  const inspect = useRunner<FileInspectResponse>();
  const [name, setName] = useState<string | null>(null);

  const onFiles = (files: File[]) => {
    const file = files[0];
    if (!file) return;
    setName(file.name);
    const form = new FormData();
    form.append("file", file);
    void inspect.run(() => postFormJson<FileInspectResponse>("/files/inspect", form));
  };

  return (
    <div className="space-y-6">
      <StepPanel
        icon={FileSearch}
        title="Inspect a .lzero file"
        description="Reads the public header only. No key is needed and nothing is decrypted."
      >
        <FileDropzone accept=".lzero" label="Choose a .lzero file" description="The header is parsed by the engine and shown as a byte map." onFiles={onFiles} />
        <ErrorNote error={inspect.error} title={name ? `Could not inspect ${name}` : "Could not inspect the file"} />
        <div aria-live="polite">
          {inspect.running ? <p className="text-sm text-muted-foreground">Parsing the header…</p> : null}
          {inspect.data ? <ByteMap info={inspect.data} /> : null}
        </div>
        <ExplainPanel title="Why the header is readable">
          <p>
            The receiver needs the algorithm ids, salt, nonce and KEM ciphertext before it can decrypt, so they sit in
            the clear. They reveal the format and sizes, not the contents. Segment widths are proportional to bytes.
            Sizes marked with a tilde are derived rather than reported by the engine.
          </p>
        </ExplainPanel>
      </StepPanel>
    </div>
  );
}

export function FilesWorkbench() {
  const caps = useCapabilities();
  const max = caps.data?.limits.max_file_bytes ?? DEFAULT_MAX;
  return (
    <div className="space-y-6">
      <ProcessingNotice />
      <Tabs defaultValue="encrypt" className="gap-5">
        <TabsList className="grid min-h-11 group-data-horizontal/tabs:h-auto w-full grid-cols-3 sm:inline-flex sm:w-fit">
          <TabsTrigger value="encrypt" className="min-h-10 px-2 sm:px-4">
            <FileUp aria-hidden />
            Encrypt
          </TabsTrigger>
          <TabsTrigger value="decrypt" className="min-h-10 px-2 sm:px-4">
            <Unlock aria-hidden />
            Decrypt
          </TabsTrigger>
          <TabsTrigger value="inspect" className="min-h-10 px-2 sm:px-4">
            <FileSearch aria-hidden />
            Inspect
          </TabsTrigger>
        </TabsList>
        <TabsContent value="encrypt" forceMount className="data-[state=inactive]:hidden">
          <EncryptTab maxBytes={max} />
        </TabsContent>
        <TabsContent value="decrypt" forceMount className="data-[state=inactive]:hidden">
          <DecryptTab maxBytes={max} />
        </TabsContent>
        <TabsContent value="inspect" forceMount className="data-[state=inactive]:hidden">
          <InspectTab />
        </TabsContent>
      </Tabs>
    </div>
  );
}
