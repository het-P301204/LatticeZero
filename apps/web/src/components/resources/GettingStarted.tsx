"use client";

import { motion } from "motion/react";
import { ArrowRight, BookOpenText, Gauge, KeyRound, Network, PenLine, Radar, Sparkles, Timer, type LucideIcon } from "lucide-react";
import Link from "next/link";
import { useEffect, useState, type ReactNode } from "react";
import { EASE, ErrorState, StatusPill, useReduced } from "@/components/lz";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api/client";
import { useCapabilities } from "@/lib/api/hooks";
import type { TlsLabEndpoint } from "@/lib/api/types";
import { cn } from "@/lib/utils";

type Kind = "real" | "illustration";

interface Step {
  id: string;
  title: string;
  icon: LucideIcon;
  href: string;
  cta: string;
  kind: Kind;
  shows: string;
  note?: string;
}

const STEPS: Step[] = [
  {
    id: "encrypt",
    title: "Try the PQC encryption lab",
    icon: KeyRound,
    href: "/lab/encryption",
    cta: "Open encryption lab",
    kind: "real",
    shows: "ML-KEM is a key-encapsulation mechanism, not an encryption algorithm. The lab pairs it with HKDF and AES-256-GCM to encrypt a message.",
  },
  {
    id: "sign",
    title: "Sign a document",
    icon: PenLine,
    href: "/lab/signatures",
    cta: "Open signatures",
    kind: "real",
    shows: "ML-DSA and SLH-DSA signatures prove integrity and possession of a key. They do not hide content. You can compare their sizes with classical signatures.",
  },
  {
    id: "tls",
    title: "Run the hybrid TLS comparison",
    icon: Network,
    href: "/lab/tls",
    cta: "Open TLS lab",
    kind: "real",
    shows: "A real handshake against the lab endpoints, once with a classical client and once with a hybrid one. Key exchange and certificate authentication are shown separately.",
  },
  {
    id: "scan",
    title: "Scan a website",
    icon: Radar,
    href: "/assess/scanner",
    cta: "Open scanner",
    kind: "real",
    shows: "A low-impact set of TLS handshakes against a host you are authorised to assess. It observes the public edge, which may be a CDN rather than the origin.",
  },
  {
    id: "readiness",
    title: "Read the readiness result",
    icon: Gauge,
    href: "/assess/readiness",
    cta: "Open readiness",
    kind: "real",
    shows: "A transparent score from observed settings. Unknown is not counted as a failure, and coverage is reported next to the score.",
  },
  {
    id: "bench",
    title: "Benchmark algorithms",
    icon: Timer,
    href: "/research/benchmarks",
    cta: "Open benchmarks",
    kind: "real",
    shows: "Timings and sizes measured on this machine with perf_counter. Compare algorithms within one run.",
  },
  {
    id: "algos",
    title: "Browse the algorithm reference",
    icon: BookOpenText,
    href: "/research/algorithms",
    cta: "Open explorer",
    kind: "illustration",
    shows: "Reference material from the standards: parameter sets, sizes and migration notes. These are published values, not measurements from your machine.",
  },
  {
    id: "play",
    title: "Read the interactive playground",
    icon: Sparkles,
    href: "/lab/playground",
    cta: "Open playground",
    kind: "illustration",
    shows: "A visual walk-through of the ideas. It illustrates the flow, so use the lab pages above when you want measured results.",
  },
];

function KindPill({ kind }: { kind: Kind }) {
  return kind === "real" ? (
    <StatusPill tone="success">Real operation</StatusPill>
  ) : (
    <StatusPill tone="neutral">Illustration</StatusPill>
  );
}

function EngineCheck() {
  const caps = useCapabilities();
  const [endpoints, setEndpoints] = useState<TlsLabEndpoint[] | null>(null);
  const [labError, setLabError] = useState(false);

  useEffect(() => {
    let live = true;
    api
      .get<TlsLabEndpoint[]>("/tls/lab/endpoints")
      .then((d) => live && setEndpoints(d))
      .catch(() => live && setLabError(true));
    return () => {
      live = false;
    };
  }, []);

  if (caps.loading) return <Skeleton className="h-28 rounded-2xl" aria-hidden />;
  if (caps.offline || !caps.data) {
    return (
      <ErrorState
        title="The engine is not reachable"
        message="Start the LatticeZero API, then check again. Everything on this page except the engine check still loads."
        onRetry={() => void caps.refresh()}
        retryLabel="Check again"
      />
    );
  }
  const c = caps.data;
  const up = endpoints?.filter((e) => e.status === "up").length ?? 0;
  return (
    <dl className="grid grid-cols-1 gap-4 text-sm sm:grid-cols-3">
      <div>
        <dt className="text-muted-foreground">OpenSSL (native)</dt>
        <dd className="mt-1 font-mono break-words tabular">{c.tls.available ? c.tls.openssl : "Unavailable"}</dd>
      </div>
      <div>
        <dt className="text-muted-foreground">Providers</dt>
        <dd className="mt-1 flex flex-wrap gap-1.5">
          {c.providers.map((p) => (
            <StatusPill key={p.id} tone={p.available ? "success" : "danger"}>
              {p.name}
            </StatusPill>
          ))}
        </dd>
      </div>
      <div>
        <dt className="text-muted-foreground">TLS lab endpoints</dt>
        <dd className="mt-1">
          {labError ? (
            <StatusPill tone="danger">Not reachable</StatusPill>
          ) : !endpoints ? (
            <span className="text-muted-foreground">Checking…</span>
          ) : (
            <StatusPill tone={up === endpoints.length && up > 0 ? "success" : up > 0 ? "warning" : "danger"}>
              {up} of {endpoints.length} up
            </StatusPill>
          )}
        </dd>
      </div>
    </dl>
  );
}

export function GettingStarted() {
  const reduce = useReduced();
  return (
    <div className="max-w-3xl">
      <ol className="relative space-y-6">
        {/* Spine that draws once on load; the sequence is real, so numbering is meaningful. */}
        <motion.span
          aria-hidden
          className="absolute top-4 bottom-4 left-[19px] w-px origin-top bg-border"
          initial={reduce ? false : { scaleY: 0 }}
          animate={{ scaleY: 1 }}
          transition={{ duration: 0.9, ease: EASE }}
        />

        <StepShell index={0} icon={Gauge} title="Check the engine" delay={0}>
          <p className="text-sm text-muted-foreground">
            Everything below runs in the LatticeZero engine on this machine. This is its live status.
          </p>
          <div className="mt-4 rounded-2xl border border-border/60 bg-surface-2 p-4">
            <EngineCheck />
          </div>
          <div className="mt-3">
            <StatusPill tone="success">Real operation</StatusPill>
          </div>
        </StepShell>

        {STEPS.map((s, i) => (
          <StepShell key={s.id} index={i + 1} icon={s.icon} title={s.title} delay={0.05 * (i + 1)}>
            <p className="max-w-[65ch] text-sm text-muted-foreground">{s.shows}</p>
            <div className="mt-3 flex flex-wrap items-center gap-3">
              <KindPill kind={s.kind} />
              <Button asChild variant="outline" className="min-h-11">
                <Link href={s.href}>
                  {s.cta}
                  <ArrowRight className="size-4" aria-hidden />
                </Link>
              </Button>
            </div>
          </StepShell>
        ))}
      </ol>
    </div>
  );
}

function StepShell({ index, icon: Icon, title, delay, children }: { index: number; icon: LucideIcon; title: string; delay: number; children: ReactNode }) {
  const reduce = useReduced();
  return (
    <motion.li
      className="relative flex gap-4"
      initial={reduce ? false : { opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.24, ease: EASE, delay }}
    >
      <span
        className={cn(
          "relative z-10 grid size-10 shrink-0 place-items-center rounded-full border bg-surface text-primary-text",
        )}
      >
        <Icon className="size-[18px]" aria-hidden />
      </span>
      <div className="min-w-0 flex-1 rounded-[20px] border bg-surface p-5">
        <h2 className="text-[1.125rem] leading-snug">
          <span className="sr-only">Step {index + 1}: </span>
          {title}
        </h2>
        <div className="mt-2">{children}</div>
      </div>
    </motion.li>
  );
}
