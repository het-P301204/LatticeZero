"use client";

import { motion } from "motion/react";
import { KeyRound, ShieldCheck } from "lucide-react";
import type { ReactNode } from "react";
import { Panel } from "@/components/lz/Panel";
import { SizeBadge, StatusPill, TimingBadge, type StatusTone } from "@/components/lz/badges";
import { EASE, useReduced } from "@/components/lz/motion";
import type { TLSObservation, TlsGroupKind } from "@/lib/api/types";
import { ErrorNote } from "./errors";
import { Facts } from "./ui";

const KIND: Record<TlsGroupKind, { label: string; tone: StatusTone }> = {
  hybrid_pqc: { label: "Hybrid", tone: "success" },
  pqc: { label: "Post-quantum", tone: "success" },
  classical: { label: "Classical", tone: "neutral" },
  unknown: { label: "Unknown", tone: "warning" },
};

export function GroupKindBadge({ kind }: { kind: TlsGroupKind }) {
  const k = KIND[kind] ?? KIND.unknown;
  return <StatusPill tone={k.tone}>{k.label}</StatusPill>;
}

function Card({ icon, title, children, delay }: { icon: ReactNode; title: string; children: ReactNode; delay: number }) {
  const reduce = useReduced();
  return (
    <motion.section
      initial={reduce ? false : { opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.24, ease: EASE, delay: reduce ? 0 : delay }}
      className="min-w-0 space-y-4 rounded-2xl border border-border/60 bg-surface-2 p-4"
    >
      <h3 className="flex items-center gap-2 text-base">
        {icon}
        {title}
      </h3>
      {children}
    </motion.section>
  );
}

/**
 * One handshake observation. Key exchange and authentication are separate cards on purpose:
 * a hybrid key exchange says nothing about whether the certificate is post-quantum.
 */
export function TlsObservationPanel({ observation: o, title = "Handshake observation" }: { observation: TLSObservation; title?: string }) {
  if (!o.ok) {
    return (
      <Panel title={title}>
        <div className="space-y-3">
          <ErrorNote
            error={new Error(o.error ?? "The handshake failed.")}
            title={`Handshake to ${o.target.host}:${o.target.port} failed`}
          />
          {o.error_code ? <p className="font-mono text-xs text-muted-foreground">Error code: {o.error_code}</p> : null}
          <p className="text-sm text-muted-foreground">
            Offered groups: <span className="font-mono">{o.offered_groups.join(", ") || "none"}</span>. If the lab endpoint is
            down, start it with <span className="font-mono">python services/tls-lab/lab.py</span>.
          </p>
        </div>
      </Panel>
    );
  }
  const c = o.certificate;
  return (
    <Panel
      title={title}
      description={`${o.target.host}:${o.target.port} (${o.target.ip}), measured ${new Date(o.measured_at).toLocaleTimeString()}`}
      actions={
        <>
          <TimingBadge ms={o.handshake_ms} label="handshake" />
          <SizeBadge bytes={o.bytes_sent} label="sent" />
          <SizeBadge bytes={o.bytes_received} label="received" />
        </>
      }
    >
      <div className="space-y-4" aria-live="polite">
        <Facts
          items={[
            { label: "TLS version", value: o.tls_version ?? "unknown" },
            { label: "Cipher suite", value: o.cipher_suite ?? "unknown" },
            { label: "Hello retry", value: o.hello_retry ? "Yes" : "No" },
            { label: "Offered groups", value: o.offered_groups.join(", ") || "none" },
          ]}
        />
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <Card icon={<KeyRound className="size-[18px] text-primary-text" aria-hidden />} title="Key exchange" delay={0}>
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-lg font-medium break-all">{o.group ?? "unknown"}</span>
              <GroupKindBadge kind={o.group_kind} />
            </div>
            <p className="text-sm text-muted-foreground">
              This is the group the two sides agreed in the handshake. It is read from the handshake itself and never
              inferred from the cipher suite, which only names the symmetric part.
            </p>
            {o.group_kind === "hybrid_pqc" ? (
              <p className="text-sm">
                Recorded traffic stays protected against a future quantum attacker, as long as the ML-KEM part holds.
              </p>
            ) : null}
          </Card>
          <Card icon={<ShieldCheck className="size-[18px] text-primary-text" aria-hidden />} title="Authentication" delay={0.06}>
            {c ? (
              <>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-lg font-medium break-all">
                    {c.public_key_algorithm}
                    {c.public_key_bits ? ` ${c.public_key_bits}` : ""}
                    {c.curve ? ` (${c.curve})` : ""}
                  </span>
                  <StatusPill tone={c.is_pqc ? "success" : "neutral"}>{c.is_pqc ? "Post-quantum certificate" : "Classical certificate"}</StatusPill>
                </div>
                <Facts
                  className="sm:grid-cols-2"
                  items={[
                    { label: "Certificate signature", value: c.signature_algorithm },
                    { label: "Handshake signature", value: o.peer_signature_algorithm ?? "unknown" },
                    { label: "Subject", value: c.subject },
                    { label: "Issuer", value: c.issuer },
                  ]}
                />
                <div className="flex flex-wrap items-center gap-2">
                  <StatusPill tone={o.verification?.trusted ? "success" : o.verification?.trusted === false ? "warning" : "neutral"}>
                    {o.verification?.trusted ? "Chain trusted" : o.verification?.trusted === false ? "Chain not trusted" : "Trust not checked"}
                  </StatusPill>
                  {o.verification ? (
                    <span className="text-sm text-muted-foreground">
                      {o.verification.message}. Hostname {o.verification.hostname_match ? "matches" : "does not match"}.
                    </span>
                  ) : null}
                </div>
                {o.chain.length > 0 ? (
                  <ol className="space-y-1 text-sm" aria-label="Certificate chain">
                    {o.chain.map((e, i) => (
                      <li key={`${e.subject}-${i}`} className="min-w-0 truncate" title={`${e.subject}, signed with ${e.signature_algorithm}`}>
                        <span className="text-muted-foreground">{i + 1}. </span>
                        <span className="font-mono text-xs">{e.subject}</span>
                        <span className="text-muted-foreground"> ({e.public_key_algorithm})</span>
                      </li>
                    ))}
                  </ol>
                ) : null}
                {!c.is_pqc ? (
                  <p className="text-sm text-muted-foreground">
                    A hybrid key exchange does not make authentication post-quantum. This certificate is still classical.
                  </p>
                ) : null}
              </>
            ) : (
              <p className="text-sm text-muted-foreground">The server did not present a certificate that could be read.</p>
            )}
          </Card>
        </div>
      </div>
    </Panel>
  );
}
