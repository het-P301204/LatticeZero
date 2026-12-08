"use client";

import { motion } from "motion/react";
import { Check, GitCompareArrows, Network, Play, RotateCw, ServerOff } from "lucide-react";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Button } from "@/components/ui/button";
import { CopyButton } from "@/components/lz/CryptoBlock";
import { ExplainPanel } from "@/components/lz/ExplainPanel";
import { Panel } from "@/components/lz/Panel";
import { ProcessingNotice, EmptyState, ErrorState } from "@/components/lz/states";
import { StatusPill, type StatusTone } from "@/components/lz/badges";
import { EASE, useReduced } from "@/components/lz/motion";
import { api } from "@/lib/api/client";
import type {
  DeploymentStatus,
  DeploymentSurface,
  TLSObservation,
  TlsClientProfile,
  TlsClientProfileId,
  TlsCompareResponse,
  TlsEndpointId,
  TlsLabEndpoint,
  TlsVerificationResponse,
} from "@/lib/api/types";
import { formatBytes, formatMs } from "@/lib/format";
import { cn } from "@/lib/utils";
import { ErrorNote } from "./errors";
import { HandshakeDiagram } from "./HandshakeDiagram";
import { GroupKindBadge, TlsObservationPanel } from "./TlsObservationPanel";
import { CommandLine, RunButton, useRunner } from "./ui";

function useLoad<T>(path: string) {
  const [state, setState] = useState<{ data: T | null; error: unknown; loading: boolean }>({ data: null, error: null, loading: true });
  const [nonce, setNonce] = useState(0);
  useEffect(() => {
    let live = true;
    api
      .get<T>(path)
      .then((data) => live && setState({ data, error: null, loading: false }))
      .catch((error) => live && setState({ data: null, error, loading: false }));
    return () => {
      live = false;
    };
  }, [path, nonce]);
  const reload = useCallback(() => {
    setState((s) => ({ ...s, loading: true, error: null }));
    setNonce((n) => n + 1);
  }, []);
  return { ...state, reload };
}

/* ---------------------------------------------------------------- */

interface Choice<T extends string> {
  id: T;
  title: string;
  lines: ReactNode;
  disabled?: boolean;
  badge?: ReactNode;
}

function ChoiceCards<T extends string>({
  label,
  value,
  onChange,
  items,
}: {
  label: string;
  value: T | null;
  onChange: (v: T) => void;
  items: Choice<T>[];
}) {
  return (
    <div role="radiogroup" aria-label={label} className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
      {items.map((it) => {
        const active = it.id === value;
        return (
          <button
            key={it.id}
            type="button"
            role="radio"
            aria-checked={active}
            disabled={it.disabled}
            onClick={() => onChange(it.id)}
            className={cn(
              "min-h-11 min-w-0 space-y-2 rounded-2xl border p-4 text-left outline-none transition-colors focus-visible:ring-3 focus-visible:ring-ring/50 disabled:cursor-not-allowed disabled:opacity-60",
              active ? "border-primary/60 bg-primary/10" : "border-border/60 bg-surface-2 hover:border-border",
            )}
          >
            <span className="flex items-start justify-between gap-2">
              <span className="font-medium">{it.title}</span>
              {active ? <Check className="size-4 shrink-0 text-primary-text" aria-hidden /> : null}
            </span>
            {it.badge}
            <span className="block space-y-1 text-sm text-muted-foreground">{it.lines}</span>
          </button>
        );
      })}
    </div>
  );
}

const chip = "inline-block rounded-full border border-border bg-background/60 px-2 py-0.5 font-mono text-xs text-foreground";

/* ---------------------------------------------------------------- */
/* Compare                                                           */
/* ---------------------------------------------------------------- */

function CompareBars({
  rows,
}: {
  rows: { label: string; unit: string; classical: number | null; hybrid: number | null; format: (n: number | null) => string }[];
}) {
  const reduce = useReduced();
  return (
    <div className="space-y-6">
      {rows.map((r) => {
        const max = Math.max(r.classical ?? 0, r.hybrid ?? 0, 1e-9);
        const delta = r.classical !== null && r.hybrid !== null ? r.hybrid - r.classical : null;
        return (
          <div key={r.label} className="space-y-2" role="group" aria-label={r.label}>
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <p className="font-medium">{r.label}</p>
              {delta !== null ? (
                <p className="text-sm text-muted-foreground">
                  Hybrid is {delta >= 0 ? "+" : "-"}
                  {r.format(Math.abs(delta))}
                  {r.classical ? ` (${(r.hybrid! / r.classical).toFixed(2)} times)` : ""}
                </p>
              ) : null}
            </div>
            {(
              [
                ["Classical", r.classical, "bg-chart-2"],
                ["Hybrid", r.hybrid, "bg-chart-1"],
              ] as const
            ).map(([name, v, color], i) => (
              <div key={name} className="grid grid-cols-[4.5rem_minmax(0,1fr)_6.5rem] items-center gap-3 text-sm">
                <span className="text-muted-foreground">{name}</span>
                <div className="h-3.5 overflow-hidden rounded-full bg-muted">
                  <motion.div
                    className={cn("h-full rounded-full", color)}
                    initial={reduce ? false : { width: 0 }}
                    animate={{ width: `${v === null ? 0 : Math.max((v / max) * 100, 2)}%` }}
                    transition={{ duration: 0.7, ease: EASE, delay: reduce ? 0 : 0.1 + i * 0.1 }}
                  />
                </div>
                <span className="text-right font-mono text-xs tabular">{r.format(v)}</span>
              </div>
            ))}
          </div>
        );
      })}
    </div>
  );
}

function CompareView({ data }: { data: TlsCompareResponse }) {
  const { classical: c, hybrid: h } = data;
  if (!c.ok || !h.ok) {
    return (
      <div className="space-y-4">
        {!c.ok ? <TlsObservationPanel observation={c} title="Classical client" /> : null}
        {!h.ok ? <TlsObservationPanel observation={h} title="Hybrid client" /> : null}
      </div>
    );
  }
  const maxBytes = Math.max(c.bytes_sent ?? 0, c.bytes_received ?? 0, h.bytes_sent ?? 0, h.bytes_received ?? 0);
  const col = (o: TLSObservation, title: string) => (
    <div className="min-w-0 space-y-2 rounded-2xl border border-border/60 bg-surface-2 p-4">
      <p className="font-medium">{title}</p>
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-sm break-all">{o.group ?? "unknown"}</span>
        <GroupKindBadge kind={o.group_kind} />
      </div>
      <p className="text-sm text-muted-foreground">
        <span className="font-mono">{o.tls_version}</span>, <span className="font-mono">{o.cipher_suite}</span>
      </p>
    </div>
  );
  return (
    <div className="space-y-6" aria-live="polite">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        {col(c, "Classical client")}
        {col(h, "Hybrid client")}
      </div>
      <CompareBars
        rows={[
          { label: "Handshake time", unit: "ms", classical: c.handshake_ms, hybrid: h.handshake_ms, format: (n) => formatMs(n) },
          { label: "Bytes sent by the client", unit: "B", classical: c.bytes_sent, hybrid: h.bytes_sent, format: (n) => formatBytes(n) },
          { label: "Bytes received from the server", unit: "B", classical: c.bytes_received, hybrid: h.bytes_received, format: (n) => formatBytes(n) },
        ]}
      />
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <HandshakeDiagram observation={c} title="Classical handshake" maxBytes={maxBytes} tone="classical" />
        <HandshakeDiagram observation={h} title="Hybrid handshake" maxBytes={maxBytes} tone="hybrid" />
      </div>
      <p className="text-sm text-muted-foreground">
        Illustration of message order. Widths of the ClientHello and server flight are proportional to the bytes measured
        for the whole handshake; individual message sizes are not measured. Timings are single runs, so treat small
        differences as noise.
      </p>
    </div>
  );
}

/* ---------------------------------------------------------------- */
/* Verification                                                      */
/* ---------------------------------------------------------------- */

const SURFACE: Record<DeploymentSurface, string> = {
  lab_endpoint: "Lab endpoint",
  app_frontend: "App frontend",
  reverse_proxy: "Reverse proxy",
  public_edge: "Public edge",
};

const STATUS: Record<DeploymentStatus, { label: string; tone: StatusTone }> = {
  confirmed_hybrid: { label: "Confirmed hybrid", tone: "success" },
  classical: { label: "Classical", tone: "neutral" },
  not_tls: { label: "Not TLS", tone: "neutral" },
  unverified: { label: "Unverified", tone: "warning" },
};

function VerificationSection() {
  const { data, error, loading, reload } = useLoad<TlsVerificationResponse>("/tls/lab/verification");
  return (
    <Panel
      title="Deployment verification"
      description="Check each surface yourself. A surface stays unverified until a handshake has confirmed its group."
    >
      {loading ? (
        <div className="space-y-3" aria-busy="true">
          <Skeleton className="h-14 rounded-2xl" />
          <Skeleton className="h-32 rounded-2xl" />
        </div>
      ) : error || !data ? (
        <ErrorState title="Could not load verification details" error={error} onRetry={reload} />
      ) : (
        <div className="space-y-6">
          <div className="space-y-3">
            <h3 className="text-base">Commands to run</h3>
            {data.commands.map((c) => (
              <div key={c.label} className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <p className="text-sm font-medium">{c.label}</p>
                  <CopyButton value={c.command} label="Copy" variant="outline" className="min-h-11 sm:min-h-9" />
                </div>
                <CommandLine command={c.command} />
              </div>
            ))}
          </div>
          <div className="overflow-x-auto rounded-2xl border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead scope="col">Surface</TableHead>
                  <TableHead scope="col">Status</TableHead>
                  <TableHead scope="col">Evidence</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.deployment.map((d) => (
                  <TableRow key={d.surface}>
                    <TableHead scope="row" className="font-medium whitespace-nowrap text-foreground">
                      {SURFACE[d.surface] ?? d.surface}
                    </TableHead>
                    <TableCell>
                      <StatusPill tone={STATUS[d.status]?.tone ?? "warning"}>{STATUS[d.status]?.label ?? d.status}</StatusPill>
                    </TableCell>
                    <TableCell className="min-w-56 text-sm whitespace-normal text-muted-foreground">{d.evidence}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </div>
      )}
    </Panel>
  );
}

/* ---------------------------------------------------------------- */

export function TlsWorkbench() {
  const endpoints = useLoad<TlsLabEndpoint[]>("/tls/lab/endpoints");
  const profiles = useLoad<TlsClientProfile[]>("/tls/lab/client-profiles");
  const [endpointId, setEndpointId] = useState<TlsEndpointId | null>(null);
  const [profileId, setProfileId] = useState<TlsClientProfileId | null>(null);
  const handshake = useRunner<TLSObservation>();
  const compare = useRunner<TlsCompareResponse>();

  const eps = endpoints.data ?? [];
  const prof = profiles.data ?? [];
  const anyUp = eps.some((e) => e.status === "up");
  const selectedEndpoint = endpointId ?? (eps.find((e) => e.id === "hybrid" && e.status === "up") ?? eps.find((e) => e.status === "up"))?.id ?? null;
  const selectedProfile = profileId ?? (prof.find((p) => p.id === "hybrid") ?? prof[0])?.id ?? null;
  const ready = selectedEndpoint !== null && selectedProfile !== null;

  const runHandshake = () => {
    if (!ready) return;
    compare.reset();
    void handshake.run(() =>
      api.post<TLSObservation>("/tls/lab/handshake", { endpoint_id: selectedEndpoint, client_profile: selectedProfile }),
    );
  };
  const runCompare = () => {
    if (!selectedEndpoint) return;
    handshake.reset();
    void compare.run(() => api.post<TlsCompareResponse>("/tls/lab/compare", { endpoint_id: selectedEndpoint }));
  };

  const recheck = () => {
    endpoints.reload();
    profiles.reload();
  };

  return (
    <div className="space-y-6">
      <ProcessingNotice />

      <Panel
        title="Lab endpoints and client"
        description="The engine opens a real TLS connection from a client profile to one of the lab servers and records what was negotiated."
        icon={Network}
        actions={
          <Button type="button" variant="outline" className="min-h-11" onClick={recheck}>
            <RotateCw className="size-4" aria-hidden />
            Recheck endpoints
          </Button>
        }
      >
        {endpoints.loading || profiles.loading ? (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3" aria-busy="true">
            {[0, 1, 2].map((i) => (
              <Skeleton key={i} className="h-36 rounded-2xl" />
            ))}
          </div>
        ) : endpoints.error || profiles.error ? (
          <ErrorState
            title="Could not load the lab"
            error={endpoints.error ?? profiles.error}
            onRetry={recheck}
          />
        ) : !anyUp ? (
          <EmptyState
            icon={ServerOff}
            title="The lab endpoints are not running"
            action={
              <div className="w-full max-w-xl space-y-2 text-left">
                <CommandLine command="python services/tls-lab/lab.py" />
                <p className="text-sm text-muted-foreground">Run it from the repository root, then recheck.</p>
              </div>
            }
          >
            The handshake lab needs its three local TLS servers. They need OpenSSL 3.5 or newer for hybrid groups.
          </EmptyState>
        ) : (
          <div className="space-y-6">
            <div className="space-y-2">
              <h3 className="text-base">Server endpoint</h3>
              <ChoiceCards
                label="Lab endpoint"
                value={selectedEndpoint}
                onChange={setEndpointId}
                items={eps.map((e) => ({
                  id: e.id,
                  title: e.name,
                  disabled: e.status === "down",
                  badge: <StatusPill tone={e.status === "up" ? "success" : "danger"}>{e.status === "up" ? "Up" : "Down"}</StatusPill>,
                  lines: (
                    <>
                      <span className="block">{e.description}</span>
                      <span className="block font-mono text-xs">
                        {e.host}:{e.port}
                      </span>
                      <span className="flex flex-wrap items-center gap-1.5">
                        <span className="text-xs">Groups</span>
                        {e.server_groups.map((g) => (
                          <span key={g} className={chip}>
                            {g}
                          </span>
                        ))}
                      </span>
                      <span className="flex flex-wrap items-center gap-1.5">
                        <span className="text-xs">Certificate</span>
                        <span className={chip}>{e.certificate_algorithm}</span>
                      </span>
                    </>
                  ),
                }))}
              />
            </div>
            <div className="space-y-2">
              <h3 className="text-base">Client profile</h3>
              <ChoiceCards
                label="Client profile"
                value={selectedProfile}
                onChange={setProfileId}
                items={prof.map((p) => ({
                  id: p.id,
                  title: p.name,
                  lines: (
                    <span className="flex flex-wrap items-center gap-1.5">
                      <span className="text-xs">Offers</span>
                      {p.groups.map((g) => (
                        <span key={g} className={chip}>
                          {g}
                        </span>
                      ))}
                    </span>
                  ),
                }))}
              />
            </div>
            <div className="flex flex-wrap gap-3">
              <RunButton onClick={runHandshake} disabled={!ready} loading={handshake.running} loadingLabel="Running handshake">
                <Play className="size-4" aria-hidden />
                Run handshake
              </RunButton>
              <RunButton variant="outline" onClick={runCompare} disabled={!selectedEndpoint} loading={compare.running} loadingLabel="Comparing">
                <GitCompareArrows className="size-4" aria-hidden />
                Compare classical vs hybrid
              </RunButton>
            </div>
            <ErrorNote error={handshake.error ?? compare.error} title="The request failed" />
          </div>
        )}
      </Panel>

      {handshake.data ? <TlsObservationPanel observation={handshake.data} /> : null}
      {compare.data ? (
        <Panel title="Classical vs hybrid" description="Same endpoint, two client profiles, two real handshakes.">
          <CompareView data={compare.data} />
        </Panel>
      ) : null}

      <ExplainPanel title="Key exchange and authentication are separate">
        <p>
          A hybrid group such as X25519MLKEM768 protects the session key against a future quantum computer that could
          decrypt recorded traffic. The certificate and handshake signature, which prove the server&apos;s identity, are
          chosen independently. Today most certificates are still classical, so a hybrid handshake does not mean the
          whole connection is post-quantum.
        </p>
      </ExplainPanel>

      <VerificationSection />
    </div>
  );
}
