"use client";

import { Check, CircleHelp, KeyRound, ShieldCheck, TriangleAlert, X } from "lucide-react";
import type { ReactNode } from "react";
import { SizeBadge, StatusPill, TimingBadge, type StatusTone } from "@/components/lz/badges";
import { Inset, Panel } from "@/components/lz/Panel";
import { CopyButton } from "@/components/lz/CryptoBlock";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type {
  GroupNegotiation,
  Scan,
  ScanHttp,
  ScanProbe,
  ScanTls,
  TlsCertificate,
  TlsChainEntry,
  TlsVerification,
  VersionSupport,
} from "@/lib/api/types";
import { formatDate } from "@/lib/format";
import { cn } from "@/lib/utils";

/* ---------------------------------------------------------------- */
/* Small building blocks                                              */
/* ---------------------------------------------------------------- */

export function Fact({ label, children, mono }: { label: string; children: ReactNode; mono?: boolean }) {
  return (
    <div className="min-w-0">
      <dt className="text-sm text-muted-foreground">{label}</dt>
      <dd className={cn("mt-0.5 break-words", mono && "font-mono text-sm")}>{children ?? "—"}</dd>
    </div>
  );
}

const VERSION_TEXT: Record<VersionSupport, string> = {
  supported: "Supported",
  not_supported: "Not supported",
  error: "Test error",
  not_tested: "Not tested",
};

function versionTone(version: string, v: VersionSupport): StatusTone {
  if (v === "error") return "warning";
  if (v === "not_tested") return "neutral";
  const legacy = version === "TLSv1.0" || version === "TLSv1.1";
  if (v === "supported") return legacy ? "warning" : "success";
  return legacy ? "success" : "neutral";
}

/** TLS versions as a 4-cell matrix. Deprecated versions that are accepted say so in text. */
export function TlsVersionMatrix({ versions }: { versions: ScanTls["versions"] }) {
  const order = ["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1.0"] as const;
  return (
    <dl className="grid grid-cols-2 gap-2.5">
      {order.map((v) => {
        const s = versions[v] ?? "not_tested";
        const legacy = (v === "TLSv1.0" || v === "TLSv1.1") && s === "supported";
        return (
          <Inset key={v} className="space-y-2 p-3.5">
            <dt className="font-mono text-sm">{v.replace("TLSv", "TLS ")}</dt>
            <dd>
              <StatusPill tone={versionTone(v, s)}>
                {VERSION_TEXT[s]}
                {legacy ? " (deprecated)" : ""}
              </StatusPill>
            </dd>
          </Inset>
        );
      })}
    </dl>
  );
}

const GROUP_TEXT: Record<GroupNegotiation, { text: string; tone: StatusTone }> = {
  negotiated: { text: "Negotiated", tone: "success" },
  not_negotiated: { text: "Not negotiated", tone: "neutral" },
  error: { text: "Test error", tone: "warning" },
};

/** Which hybrid groups the server selected when offered. */
export function HybridGroupMatrix({ groups }: { groups: ScanTls["hybrid_groups"] }) {
  const entries = Object.entries(groups);
  if (entries.length === 0) return <p className="text-sm text-muted-foreground">No hybrid groups were tested.</p>;
  return (
    <dl className="space-y-2.5">
      {entries.map(([name, state]) => {
        const g = GROUP_TEXT[state] ?? GROUP_TEXT.error;
        return (
          <Inset key={name} className="flex flex-wrap items-center justify-between gap-2 p-3.5">
            <dt className="font-mono text-sm break-all">{name}</dt>
            <dd>
              <StatusPill tone={g.tone}>{g.text}</StatusPill>
            </dd>
          </Inset>
        );
      })}
    </dl>
  );
}

/* ---------------------------------------------------------------- */
/* Key exchange vs authentication                                     */
/* ---------------------------------------------------------------- */

export function KeyExchangePanel({ tls }: { tls: ScanTls | null }) {
  const hybrid = tls ? Object.values(tls.hybrid_groups).includes("negotiated") : false;
  return (
    <Panel
      icon={KeyRound}
      title="Key exchange"
      description="How the two sides agree on a session key. This is what hybrid groups protect against recorded-traffic attacks."
      className="h-full"
    >
      {tls ? (
        <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Fact label="Negotiated group" mono>
            {tls.negotiated_group ?? "None"}
          </Fact>
          <Fact label="Classical group seen" mono>
            {tls.classical_group ?? "None"}
          </Fact>
          <Fact label="Hybrid group negotiated">{hybrid ? "Yes, with the tested client" : "No, under tested conditions"}</Fact>
          <Fact label="Cipher suite" mono>
            {tls.cipher_suite ?? "None"}
          </Fact>
        </dl>
      ) : (
        <p className="text-sm text-muted-foreground">No TLS data was collected.</p>
      )}
    </Panel>
  );
}

export function AuthenticationPanel({ tls }: { tls: ScanTls | null }) {
  const cert = tls?.certificate ?? null;
  return (
    <Panel
      icon={ShieldCheck}
      title="Authentication"
      description="How the server proves its identity. Hybrid key exchange does not change this: certificates and signatures are assessed separately."
      className="h-full"
    >
      {cert ? (
        <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Fact label="Certificate key" mono>
            {cert.public_key_algorithm}
            {cert.public_key_bits ? ` ${cert.public_key_bits}` : ""}
            {cert.curve ? ` (${cert.curve})` : ""}
          </Fact>
          <Fact label="Signature algorithm" mono>
            {cert.signature_algorithm}
          </Fact>
          <Fact label="Post-quantum certificate">
            {cert.is_pqc ? "Yes" : "No, classical algorithm (quantum-vulnerable signature)"}
          </Fact>
          <Fact label="Chain verification">
            <VerificationPill v={tls?.verification ?? null} />
          </Fact>
        </dl>
      ) : (
        <p className="text-sm text-muted-foreground">No certificate was captured.</p>
      )}
    </Panel>
  );
}

function VerificationPill({ v }: { v: TlsVerification | null }) {
  if (!v) return <StatusPill tone="neutral" icon={CircleHelp}>Not verified</StatusPill>;
  if (v.trusted === null) return <StatusPill tone="neutral" icon={CircleHelp}>Chain not checked</StatusPill>;
  return v.trusted && v.hostname_match ? (
    <StatusPill tone="success">Trusted, hostname matches</StatusPill>
  ) : (
    <StatusPill tone="warning" icon={TriangleAlert}>
      {v.trusted ? "Trusted, hostname mismatch" : "Not trusted"}
    </StatusPill>
  );
}

/* ---------------------------------------------------------------- */
/* Probes                                                             */
/* ---------------------------------------------------------------- */

export function ProbesTable({ probes }: { probes: ScanProbe[] }) {
  if (probes.length === 0) {
    return (
      <Panel title="Probes" description="Each probe is one real TLS handshake.">
        <p className="text-sm text-muted-foreground">No probes were recorded.</p>
      </Panel>
    );
  }
  return (
    <Panel
      title="Probes"
      description="Each probe is one real TLS handshake with a different set of offered groups. Timings and byte counts are measured."
      padding="none"
    >
      <div className="scrollbar-thin mt-4 overflow-x-auto border-t">
        <Table>
          <caption className="sr-only">TLS probes: offered groups, negotiated group, duration and bytes</caption>
          <TableHeader>
            <TableRow>
              <TableHead scope="col" className="pl-5">Probe</TableHead>
              <TableHead scope="col">Offered groups</TableHead>
              <TableHead scope="col">Negotiated</TableHead>
              <TableHead scope="col">Result</TableHead>
              <TableHead scope="col">Time</TableHead>
              <TableHead scope="col" className="pr-5">Bytes sent / received</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {probes.map((p) => {
              const o = p.observation;
              return (
                <TableRow key={p.id}>
                  <TableHead scope="row" className="max-w-[16rem] pl-5 align-top font-normal whitespace-normal">
                    <span className="block font-medium text-foreground">{p.label}</span>
                    <span className="block text-xs text-muted-foreground">{p.purpose}</span>
                  </TableHead>
                  <TableCell className="max-w-[14rem] align-top font-mono text-xs whitespace-normal break-words">
                    {o.offered_groups.join(", ") || "—"}
                  </TableCell>
                  <TableCell className="align-top font-mono text-xs">
                    {o.group ?? "—"}
                    {o.hello_retry ? <span className="block font-sans text-muted-foreground">after HelloRetryRequest</span> : null}
                  </TableCell>
                  <TableCell className="align-top">
                    {o.ok ? (
                      <StatusPill tone="success" icon={Check}>
                        {o.tls_version ?? "OK"}
                      </StatusPill>
                    ) : (
                      <StatusPill tone="danger" icon={X}>
                        Failed
                      </StatusPill>
                    )}
                    {!o.ok && o.error ? <span className="mt-1 block max-w-[14rem] text-xs text-muted-foreground">{o.error}</span> : null}
                  </TableCell>
                  <TableCell className="align-top">
                    {o.handshake_ms !== null ? <TimingBadge ms={o.handshake_ms} /> : "—"}
                  </TableCell>
                  <TableCell className="pr-5 align-top">
                    <span className="flex flex-wrap gap-1.5">
                      <SizeBadge bytes={o.bytes_sent} label="out" />
                      <SizeBadge bytes={o.bytes_received} label="in" />
                    </span>
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </div>
    </Panel>
  );
}

/* ---------------------------------------------------------------- */
/* Certificate                                                        */
/* ---------------------------------------------------------------- */

function expiryTone(days: number): StatusTone {
  return days < 0 ? "danger" : days < 30 ? "warning" : "success";
}

export function CertificatePanel({ tls }: { tls: ScanTls | null }) {
  const cert: TlsCertificate | null = tls?.certificate ?? null;
  const chain: TlsChainEntry[] = tls?.chain ?? [];
  const v = tls?.verification ?? null;
  return (
    <Panel title="Certificate and chain" description="The leaf certificate presented by the server and the chain behind it.">
      {cert ? (
        <div className="space-y-5">
          <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3">
            <Fact label="Subject" mono>
              {cert.subject}
            </Fact>
            <Fact label="Issuer" mono>
              {cert.issuer}
            </Fact>
            <Fact label="Valid">
              {formatDate(cert.not_before)} to {formatDate(cert.not_after)}{" "}
              <StatusPill tone={expiryTone(cert.days_remaining)} className="ml-1">
                {cert.days_remaining < 0 ? `Expired ${Math.abs(cert.days_remaining)} days ago` : `${cert.days_remaining} days left`}
              </StatusPill>
            </Fact>
            <Fact label="Alternative names" mono>
              {cert.san.length ? cert.san.join(", ") : "None"}
            </Fact>
            <Fact label="Verification">
              <VerificationPill v={v} />
              {v ? <span className="mt-1 block text-sm text-muted-foreground">{v.message}</span> : null}
            </Fact>
            <Fact label="SHA-256 fingerprint" mono>
              <span className="flex items-start gap-1">
                <span className="break-all">{cert.sha256}</span>
                <CopyButton value={cert.sha256} aria-label="Copy certificate fingerprint" />
              </span>
            </Fact>
          </dl>
          {chain.length > 0 ? (
            <div>
              <h3 className="text-base">Chain</h3>
              <ol className="mt-3 space-y-2.5">
                {chain.map((c, i) => (
                  <li key={`${c.subject}-${i}`}>
                    <Inset className="space-y-1 p-3.5">
                      <p className="text-sm font-medium break-words">
                        <span className="mr-2 text-muted-foreground tabular">{i + 1}.</span>
                        <span className="font-mono">{c.subject}</span>
                      </p>
                      <p className="text-sm break-words text-muted-foreground">
                        Issued by <span className="font-mono">{c.issuer}</span>
                      </p>
                      <p className="font-mono text-xs text-muted-foreground">
                        {c.public_key_algorithm}
                        {c.public_key_bits ? ` ${c.public_key_bits}` : ""} · {c.signature_algorithm} · expires {formatDate(c.not_after)}
                      </p>
                    </Inset>
                  </li>
                ))}
              </ol>
            </div>
          ) : null}
        </div>
      ) : (
        <p className="text-sm text-muted-foreground">No certificate was captured.</p>
      )}
    </Panel>
  );
}

/* ---------------------------------------------------------------- */
/* HTTP headers                                                       */
/* ---------------------------------------------------------------- */

export function HttpPanel({ http }: { http: ScanHttp | null }) {
  if (!http) {
    return (
      <Panel title="HTTP security headers">
        <p className="text-sm text-muted-foreground">No HTTP response was collected.</p>
      </Panel>
    );
  }
  const headers = Object.entries(http.headers);
  const { hsts } = http;
  return (
    <Panel
      title="HTTP security headers"
      description="Read from a single HEAD request. Headers are a secondary signal and do not affect key exchange."
    >
      <div className="space-y-5">
        {http.error ? (
          <p role="alert" className="rounded-xl border border-warning/40 bg-warning/10 px-4 py-3 text-sm">
            HTTP request failed: {http.error}
          </p>
        ) : null}
        <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <Fact label="Status">{http.status ?? "—"}</Fact>
          <Fact label="HSTS">
            <StatusPill tone={hsts.present ? "success" : "warning"}>{hsts.present ? "Present" : "Missing"}</StatusPill>
          </Fact>
          <Fact label="HSTS max-age" mono>
            {hsts.present && hsts.max_age !== null ? `${hsts.max_age} s (${Math.round(hsts.max_age / 86400)} days)` : "—"}
          </Fact>
          <Fact label="Subdomains and preload">
            {hsts.present
              ? `${hsts.include_subdomains ? "includeSubDomains" : "no includeSubDomains"}, ${hsts.preload ? "preload" : "no preload"}`
              : "—"}
          </Fact>
        </dl>
        {headers.length > 0 ? (
          <div className="scrollbar-thin overflow-x-auto rounded-2xl border">
            <Table>
              <caption className="sr-only">Response headers</caption>
              <TableHeader>
                <TableRow>
                  <TableHead scope="col">Header</TableHead>
                  <TableHead scope="col">Value</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {headers.map(([k, val]) => (
                  <TableRow key={k}>
                    <TableHead scope="row" className="font-mono text-xs font-normal text-foreground">{k}</TableHead>
                    <TableCell className="max-w-[28rem] font-mono text-xs whitespace-normal break-all">{val}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        ) : null}
      </div>
    </Panel>
  );
}

/* ---------------------------------------------------------------- */
/* Limitations and metadata                                           */
/* ---------------------------------------------------------------- */

export function LimitationsPanel({ scan }: { scan: Scan }) {
  return (
    <Panel title="Limitations and scan details" description="What this result can and cannot tell you.">
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <ul className="space-y-2.5 text-sm text-muted-foreground">
          {scan.limitations.length === 0 ? <li>No limitations were reported.</li> : null}
          {scan.limitations.map((l) => (
            <li key={l} className="flex gap-2.5">
              <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warning" aria-hidden />
              <span>{l}</span>
            </li>
          ))}
        </ul>
        <dl className="grid grid-cols-2 gap-4">
          <Fact label="Scanner version" mono>
            {scan.scanner_version}
          </Fact>
          <Fact label="Port" mono>
            {scan.port}
          </Fact>
          <Fact label="Resolved address" mono>
            {scan.ip ?? "—"}
          </Fact>
          <Fact label="Duration">{scan.duration_ms !== null ? `${(scan.duration_ms / 1000).toFixed(1)} s` : "—"}</Fact>
          <Fact label="Started">{scan.started_at ? new Date(scan.started_at).toLocaleString("en-GB") : "—"}</Fact>
          <Fact label="Finished">{scan.finished_at ? new Date(scan.finished_at).toLocaleString("en-GB") : "—"}</Fact>
          {scan.resolved_ips.length > 1 ? (
            <div className="col-span-2">
              <Fact label="All resolved addresses" mono>
                {scan.resolved_ips.join(", ")}
              </Fact>
            </div>
          ) : null}
        </dl>
      </div>
    </Panel>
  );
}
