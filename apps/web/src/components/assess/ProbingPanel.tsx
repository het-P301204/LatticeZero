"use client";

import { motion } from "motion/react";
import { LoaderCircle, Server, Radar } from "lucide-react";
import { useEffect, useState } from "react";
import { Panel } from "@/components/lz/Panel";
import { EASE, useReduced } from "@/components/lz/motion";
import { Button } from "@/components/ui/button";
import { formatElapsed } from "./meta";

const PLANNED = [
  "Offer hybrid groups (ML-KEM combined with X25519 or NIST curves)",
  "Offer classical groups only, for comparison",
  "Check which TLS versions the server accepts",
  "Read the certificate chain and verification result",
  "Send one HEAD request for HTTP security headers",
];

interface ProbingPanelProps {
  host: string;
  status: "queued" | "running";
  /** ISO timestamp the scan was created or started. */
  since: string;
  onCancel: () => void;
  cancelling: boolean;
}

/**
 * Indeterminate probing state. The API reports only queued/running/terminal, so this
 * shows elapsed time and a travelling pulse, never per-probe progress.
 */
export function ProbingPanel({ host, status, since, onCancel, cancelling }: ProbingPanelProps) {
  const reduce = useReduced();
  const [now, setNow] = useState<number | null>(null);

  useEffect(() => {
    const first = setTimeout(() => setNow(Date.now()), 0);
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => {
      clearTimeout(first);
      clearInterval(id);
    };
  }, []);

  const start = new Date(since).getTime();
  const elapsed = now !== null && !Number.isNaN(start) ? (now - start) / 1000 : null;

  return (
    <Panel
      padding="lg"
      title={status === "queued" ? "Waiting for a scan slot" : "Probing the target"}
      description="The result appears here as soon as the scan finishes. Probe-by-probe progress is not reported by the engine."
      actions={
        <Button type="button" variant="outline" className="min-h-11 px-4" onClick={onCancel} disabled={cancelling}>
          {cancelling ? <LoaderCircle className="animate-spin" aria-hidden /> : null}
          Cancel scan
        </Button>
      }
    >
      <div className="grid grid-cols-1 items-center gap-8 lg:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)]">
        <div>
          <div className="flex items-center gap-3 sm:gap-4" aria-hidden>
            <span className="grid size-12 shrink-0 place-items-center rounded-full border border-primary/40 bg-primary/12 text-primary-text">
              <Radar className="size-6" />
            </span>
            <div className="relative h-12 flex-1">
              <span className="absolute top-1/2 right-0 left-0 h-px -translate-y-1/2 bg-border" />
              {[0, 1, 2].map((i) => (
                <motion.span
                  key={i}
                  className="absolute top-1/2 size-3 -translate-y-1/2 rounded-full bg-brand-gradient"
                  initial={{ left: reduce ? `${20 + i * 30}%` : "0%", opacity: reduce ? 1 : 0 }}
                  animate={reduce ? undefined : { left: ["0%", "96%"], opacity: [0, 1, 1, 0] }}
                  transition={{ duration: 2.4, ease: EASE, repeat: Infinity, delay: i * 0.8 }}
                />
              ))}
            </div>
            <span className="grid size-12 shrink-0 place-items-center rounded-full border bg-surface-2 text-muted-foreground">
              <Server className="size-6" />
            </span>
          </div>
          <p className="mt-4 truncate font-mono text-sm text-muted-foreground">{host}</p>
          <p role="status" aria-live="polite" className="mt-3 text-base font-medium">
            {status === "queued" ? "Queued" : "Scan running"}
          </p>
          <p className="text-sm text-muted-foreground tabular">
            Elapsed {elapsed === null ? "—" : formatElapsed(elapsed)}
          </p>
        </div>

        <div>
          <h3 className="text-sm font-medium">What this scan does, in no particular order</h3>
          <ul className="mt-3 space-y-2.5 text-sm text-muted-foreground">
            {PLANNED.map((p) => (
              <li key={p} className="flex gap-2.5">
                <span aria-hidden className="mt-2 size-1.5 shrink-0 rounded-full bg-border" />
                {p}
              </li>
            ))}
          </ul>
        </div>
      </div>
    </Panel>
  );
}
