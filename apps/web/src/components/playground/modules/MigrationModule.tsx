"use client";

import { motion } from "motion/react";
import { ClipboardList, Gauge, RefreshCw, Rocket, SearchCheck, ShieldCheck, type LucideIcon } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { EASE, SPRING, useReduced } from "@/components/lz/motion";
import { Inset, Panel } from "@/components/lz/Panel";
import { StatusPill } from "@/components/lz/badges";
import { cn } from "@/lib/utils";

interface Phase {
  id: string;
  name: string;
  icon: LucideIcon;
  summary: string;
  activities: string[];
  output: string;
  tool?: { href: string; label: string };
}

const PHASES: Phase[] = [
  {
    id: "inventory",
    name: "Inventory",
    icon: SearchCheck,
    summary: "Find where public-key cryptography is used: TLS endpoints, certificates, code signing, VPNs, stored data.",
    activities: ["List every system that negotiates keys or signs data", "Record algorithms, key sizes, and who owns each system", "Note third-party dependencies you cannot change yourself"],
    output: "A cryptographic inventory",
    tool: { href: "/assess/scanner", label: "Scan a website" },
  },
  {
    id: "prioritise",
    name: "Prioritise",
    icon: ClipboardList,
    summary: "Rank by how long the data must stay confidential and how hard each system is to change.",
    activities: ["Apply the Mosca inequality per data class", "Flag long-lived secrets exposed to record-now-decrypt-later", "Map dependencies: what must move first"],
    output: "A ranked migration backlog",
    tool: { href: "/research/threats", label: "Open the threat simulator" },
  },
  {
    id: "pilot",
    name: "Hybrid pilot",
    icon: Gauge,
    summary: "Turn on hybrid key exchange (X25519MLKEM768) somewhere low-risk and measure the cost.",
    activities: ["Enable hybrid groups on a staging endpoint", "Measure handshake size and latency", "Find middleboxes and clients that choke on larger key shares"],
    output: "Measured results and a list of blockers",
    tool: { href: "/lab/tls", label: "Compare handshakes" },
  },
  {
    id: "rollout",
    name: "Rollout",
    icon: Rocket,
    summary: "Extend by priority, keeping the classical fallback until clients have caught up.",
    activities: ["Roll out in waves with a rollback plan", "Plan certificate and signature migration as its own track", "Update contracts and vendor requirements"],
    output: "Production systems on hybrid key exchange",
    tool: { href: "/assess/roadmap", label: "See a roadmap" },
  },
  {
    id: "validate",
    name: "Validate",
    icon: ShieldCheck,
    summary: "Confirm from the outside that the configuration is what you intended, and keep checking.",
    activities: ["Re-scan every public surface", "Compare against the inventory", "Record evidence and schedule the next review"],
    output: "Verified state and an audit trail",
    tool: { href: "/assess/history", label: "Scan history" },
  },
];

const CONFIGS = [
  { id: "classical", label: "Classical", groups: ["x25519", "secp256r1"], note: "Quantum-vulnerable key exchange." },
  { id: "hybrid", label: "Hybrid", groups: ["X25519MLKEM768", "x25519"], note: "Hybrid first, classical fallback for older clients." },
  { id: "future", label: "A future group", groups: ["<next-standard-group>", "X25519MLKEM768"], note: "Swapped by configuration if a component is ever weakened." },
] as const;

export function MigrationModule() {
  const reduce = useReduced();
  const [sel, setSel] = useState(0);
  const [cfg, setCfg] = useState<(typeof CONFIGS)[number]["id"]>("hybrid");
  const phase = PHASES[sel];
  const config = CONFIGS.find((c) => c.id === cfg)!;
  const Icon = phase.icon;

  return (
    <section aria-label="Crypto migration" className="space-y-4">
      <Panel
        title="Crypto migration"
        description="Five phases from knowing what you have to proving what you run. Select a phase to see what it involves."
        actions={<StatusPill tone="neutral">Illustration</StatusPill>}
        padding="lg"
      >
        <div className="rounded-3xl border border-border/60 bg-gradient-to-b from-surface-2/60 to-surface p-4 sm:p-6">
          <ol className="relative grid grid-cols-5 gap-1">
            <div aria-hidden className="absolute inset-x-[10%] top-6 h-1 rounded-full bg-muted" />
            <motion.div
              aria-hidden
              className="absolute top-6 left-[10%] h-1 origin-left rounded-full bg-brand-gradient"
              style={{ width: "80%" }}
              animate={{ scaleX: sel / (PHASES.length - 1) }}
              transition={reduce ? { duration: 0 } : { duration: 0.5, ease: EASE }}
            />
            {PHASES.map((p, i) => {
              const PIcon = p.icon;
              const active = i === sel;
              return (
                <li key={p.id} className="relative flex flex-col items-center">
                  <button
                    type="button"
                    onClick={() => setSel(i)}
                    aria-current={active ? "step" : undefined}
                    aria-label={`Phase ${i + 1}: ${p.name}`}
                    className="group flex flex-col items-center gap-2 rounded-2xl p-1 outline-none focus-visible:ring-3 focus-visible:ring-ring/50"
                  >
                    <span className="relative grid size-12 place-items-center rounded-full border border-border bg-surface">
                      {active ? <motion.span layoutId="mig-node" transition={reduce ? { duration: 0 } : SPRING} className="absolute inset-0 rounded-full bg-brand-gradient" /> : null}
                      <PIcon className={cn("relative size-5", active ? "text-white" : i < sel ? "text-primary-text" : "text-muted-foreground")} aria-hidden />
                    </span>
                    <span className={cn("text-center text-xs sm:text-sm", active ? "font-semibold" : "text-muted-foreground")}>{p.name}</span>
                  </button>
                </li>
              );
            })}
          </ol>
          <p className="mt-4 flex items-center justify-center gap-2 text-xs text-muted-foreground">
            <RefreshCw className="size-3.5" aria-hidden /> Not a one-off: validation feeds the next inventory, because algorithms keep changing.
          </p>
        </div>

        <motion.div key={phase.id} initial={reduce ? false : { opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.26, ease: EASE }} className="mt-5" aria-live="polite">
          <h3 className="flex items-center gap-2 text-xl">
            <Icon className="size-5 text-primary-text" aria-hidden />
            {sel + 1}. {phase.name}
          </h3>
          <p className="mt-2 max-w-[75ch] text-sm text-muted-foreground">{phase.summary}</p>
          <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-muted-foreground">
            {phase.activities.map((a) => (
              <li key={a}>{a}</li>
            ))}
          </ul>
          <p className="mt-3 text-sm">
            <span className="text-muted-foreground">Output:</span> {phase.output}
            {phase.tool ? (
              <>
                {" · "}
                <Link href={phase.tool.href} className="text-primary-text underline underline-offset-2">
                  {phase.tool.label}
                </Link>
              </>
            ) : null}
          </p>
        </motion.div>
      </Panel>

      <Panel
        title="Crypto-agility"
        description="Keep the algorithm in configuration, not in code, so the next change is a setting instead of a rewrite."
        padding="lg"
      >
        <div className="space-y-4">
          <div role="group" aria-label="Key exchange configuration" className="inline-flex flex-wrap rounded-xl bg-muted p-1">
            {CONFIGS.map((c) => (
              <button
                key={c.id}
                type="button"
                aria-pressed={cfg === c.id}
                onClick={() => setCfg(c.id)}
                className={cn(
                  "min-h-9 rounded-lg px-3 text-sm font-medium outline-none transition-colors focus-visible:ring-3 focus-visible:ring-ring/50",
                  cfg === c.id ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground",
                )}
              >
                {c.label}
              </button>
            ))}
          </div>
          <Inset>
            <pre className="overflow-x-auto font-mono text-[13px] leading-relaxed" aria-label="Example configuration">
              {`tls:\n  key_exchange_groups: [${config.groups.map((g) => `"${g}"`).join(", ")}]`}
            </pre>
          </Inset>
          <p className="text-sm text-muted-foreground">{config.note} The group names are real TLS group identifiers except the placeholder, which stands for whatever comes next.</p>
        </div>
      </Panel>
    </section>
  );
}
