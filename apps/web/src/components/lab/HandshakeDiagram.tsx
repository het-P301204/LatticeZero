"use client";

import { motion } from "motion/react";
import { RotateCw } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { useReduced } from "@/components/lz/motion";
import type { TLSObservation } from "@/lib/api/types";
import { formatBytes } from "@/lib/format";
import { cn } from "@/lib/utils";

interface Message {
  id: string;
  label: string;
  dir: "right" | "left";
  /** Share of the largest measured byte count, 0..1. `null` when the size is not measured. */
  share: number | null;
  note: string;
}

/**
 * Animated sequence of the TLS 1.3 flight order. The order is an illustration; the widths of the
 * ClientHello and the server flight are proportional to the measured bytes sent and received.
 */
export function HandshakeDiagram({
  observation,
  title,
  maxBytes,
  tone,
}: {
  observation: TLSObservation;
  title: string;
  /** Largest bytes value across the observations being compared, so widths are comparable. */
  maxBytes: number;
  tone: "hybrid" | "classical";
}) {
  const reduce = useReduced();
  const [play, setPlay] = useState(0);
  const sent = observation.bytes_sent ?? 0;
  const received = observation.bytes_received ?? 0;
  const max = Math.max(maxBytes, 1);
  const hybridKeyShare = observation.group_kind === "hybrid_pqc" || observation.group_kind === "pqc";

  const messages: Message[] = [
    {
      id: "ch",
      label: hybridKeyShare ? "ClientHello with key shares (hybrid)" : "ClientHello with key share",
      dir: "right",
      share: sent / max,
      note: `Client sent ${formatBytes(sent)} in total.`,
    },
    {
      id: "sh",
      label: "ServerHello, key share",
      dir: "left",
      share: received / max,
      note: `Server flight (ServerHello through Finished) was ${formatBytes(received)} in total.`,
    },
    { id: "cert", label: "Certificate and signature", dir: "left", share: null, note: "Part of the server flight. Its size is not measured separately." },
    { id: "fin", label: "Finished", dir: "right", share: null, note: "Small, not measured separately." },
  ];

  return (
    <div className="space-y-3 rounded-2xl border border-border/60 bg-surface-2 p-4">
      <div className="flex items-center justify-between gap-2">
        <p className="font-medium">{title}</p>
        <Button type="button" variant="ghost" size="sm" className="min-h-11 sm:min-h-9" onClick={() => setPlay((p) => p + 1)}>
          <RotateCw className="size-4" aria-hidden />
          Replay
        </Button>
      </div>
      <div className="grid grid-cols-[3.5rem_minmax(0,1fr)_3.5rem] items-center text-xs text-muted-foreground">
        <span>Client</span>
        <span />
        <span className="text-right">Server</span>
      </div>
      <ol className="space-y-3" key={play} aria-label={`${title}: message order`}>
        {messages.map((m, i) => {
          const pct = m.share === null ? 12 : Math.min(Math.max(m.share * 100, 12), 100);
          const toRight = m.dir === "right";
          const from = toRight ? "0%" : `${100 - pct}%`;
          const to = toRight ? `${100 - pct}%` : "0%";
          return (
            <li key={m.id} className="space-y-1">
              <div className="grid grid-cols-[3.5rem_minmax(0,1fr)_3.5rem] items-center gap-0">
                <span aria-hidden className="h-6 w-1 justify-self-start rounded-full bg-border" />
                <div className="relative h-8 overflow-hidden">
                  <span aria-hidden className="absolute inset-x-0 top-1/2 h-px bg-border" />
                  <motion.span
                    aria-hidden
                    className={cn(
                      "absolute top-1 grid h-6 place-items-center rounded-full text-[10px] font-medium text-white",
                      m.share === null ? "bg-chart-6" : tone === "hybrid" ? "bg-chart-1" : "bg-chart-2 text-background",
                    )}
                    style={{ width: `${pct}%` }}
                    initial={reduce ? { left: to } : { left: from, opacity: 0 }}
                    animate={{ left: to, opacity: 1 }}
                    transition={{ duration: reduce ? 0 : 0.55, delay: reduce ? 0 : i * 0.55, ease: [0.22, 1, 0.36, 1] }}
                  >
                    {toRight ? "→" : "←"}
                  </motion.span>
                </div>
                <span aria-hidden className="h-6 w-1 justify-self-end rounded-full bg-border" />
              </div>
              <p className="text-sm">
                <span className="font-medium">{m.label}.</span> <span className="text-muted-foreground">{m.note}</span>
              </p>
            </li>
          );
        })}
      </ol>
    </div>
  );
}
