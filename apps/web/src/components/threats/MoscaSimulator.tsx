"use client";

import { motion } from "motion/react";
import { CircleCheck, CircleAlert, ExternalLink, FlaskConical, OctagonAlert, TriangleAlert, type LucideIcon } from "lucide-react";
import { useId, useState, useSyncExternalStore } from "react";
import { AlgorithmSelect, type AlgorithmOption } from "@/components/lz/AlgorithmSelect";
import { ExplainPanel } from "@/components/lz/ExplainPanel";
import { EASE, useReduced } from "@/components/lz/motion";
import { Inset, Panel } from "@/components/lz/Panel";
import { StatusPill, type StatusTone } from "@/components/lz/badges";
import { Switch } from "@/components/ui/switch";
import { LabeledSlider } from "@/components/playground/LabeledSlider";
import { cn } from "@/lib/utils";
import { Timeline } from "./Timeline";
import {
  ALGORITHMS,
  ALGORITHM_IDS,
  SENSITIVITIES,
  URGENCY_LABEL,
  URGENCY_RULES,
  computeMosca,
  type AlgorithmId,
  type Sensitivity,
  type Urgency,
} from "./model";

const URGENCY_LOOK: Record<Urgency, { tone: StatusTone; icon: LucideIcon; text: string }> = {
  low: { tone: "success", icon: CircleCheck, text: "Under your assumptions, the quantum timeline is not what limits this data." },
  moderate: { tone: "warning", icon: CircleAlert, text: "The margin is thin, or only a limited concern applies. Worth planning, and revisiting your assumptions." },
  high: { tone: "danger", icon: TriangleAlert, text: "Under your assumptions, some data would still need protection after the hypothetical CRQC date." },
  "act-now": { tone: "danger", icon: OctagonAlert, text: "Under your assumptions, a large volume of data would outlive the algorithm. Start migration planning now." },
};

const OPTIONS: AlgorithmOption<AlgorithmId>[] = ALGORITHM_IDS.map((id) => ({
  value: id,
  label: ALGORITHMS[id].label,
  description: ALGORITHMS[id].role,
  group: ALGORITHMS[id].effect === "shor-broken" ? "Classical public-key" : ALGORITHMS[id].role.startsWith("Symmetric") ? "Symmetric" : "Post-quantum and hybrid",
}));

const noopSubscribe = () => () => {};
const nowYear = () => new Date().getFullYear();

export function MoscaSimulator() {
  const reduce = useReduced();
  const year = useSyncExternalStore(noopSubscribe, nowYear, () => 2026);
  const [x, setX] = useState(10);
  const [y, setY] = useState(5);
  const [z, setZ] = useState(15);
  const [algorithm, setAlgorithm] = useState<AlgorithmId>("RSA-2048");
  const [sensitivity, setSensitivity] = useState<Sensitivity>("moderate");
  const [policy, setPolicy] = useState(false);
  const policyId = useId();

  const result = computeMosca({ x, y, z, algorithm, sensitivity });
  const info = ALGORITHMS[algorithm];
  const look = URGENCY_LOOK[result.urgency];
  const Icon = look.icon;

  return (
    <Panel
      title="Mosca model: will it outlive the algorithm?"
      description="If the years your data must stay secret (X) plus the years migration takes (Y) exceed the years until a quantum computer could break your algorithm (Z), data is exposed."
      actions={
        <StatusPill tone="info" icon={FlaskConical}>
          Educational simulation
        </StatusPill>
      }
      padding="lg"
    >
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
        {/* Inputs */}
        <div className="space-y-5">
          <LabeledSlider
            label="X: data must stay confidential for"
            value={x}
            min={0}
            max={50}
            display={`${x} ${x === 1 ? "year" : "years"}`}
            onChange={setX}
            hint="From the moment it is protected."
          />
          <LabeledSlider
            label="Y: migration takes"
            value={y}
            min={0}
            max={20}
            display={`${y} ${y === 1 ? "year" : "years"}`}
            onChange={setY}
            hint="Inventory, testing and rollout, until new data is protected by a safe algorithm."
          />
          <LabeledSlider
            label="Z: your assumed years until a CRQC"
            value={z}
            min={1}
            max={50}
            display={`${z} ${z === 1 ? "year" : "years"}`}
            onChange={setZ}
            hint="Your assumption, not a forecast. Nobody knows this number; try several."
          />

          <AlgorithmSelect<AlgorithmId> label="Algorithm protecting the data" options={OPTIONS} value={algorithm} onValueChange={setAlgorithm} />

          <fieldset>
            <legend className="mb-2 text-sm font-medium">Data sensitivity</legend>
            <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-4">
              {SENSITIVITIES.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  aria-pressed={sensitivity === s.id}
                  title={s.hint}
                  onClick={() => setSensitivity(s.id)}
                  className={cn(
                    "min-h-10 rounded-xl border px-2 text-sm font-medium outline-none transition-colors focus-visible:ring-3 focus-visible:ring-ring/50",
                    sensitivity === s.id ? "border-primary bg-primary/12 text-primary-text" : "border-border text-muted-foreground hover:text-foreground",
                  )}
                >
                  {s.label}
                </button>
              ))}
            </div>
            <p className="mt-1.5 text-xs text-muted-foreground">{SENSITIVITIES.find((s) => s.id === sensitivity)?.hint}</p>
          </fieldset>

          <div className="flex items-start gap-3">
            <Switch id={policyId} checked={policy} onCheckedChange={setPolicy} />
            <label htmlFor={policyId} className="text-sm">
              Show NIST IR 8547 transition dates
              <span className="block text-xs text-muted-foreground">
                Policy context for planning, not a prediction.{" "}
                <a href="https://csrc.nist.gov/pubs/ir/8547/ipd" target="_blank" rel="noreferrer" className="inline-flex items-center gap-0.5 text-primary-text underline underline-offset-2">
                  NIST IR 8547 <ExternalLink className="size-3" aria-hidden />
                </a>
              </span>
            </label>
          </div>
        </div>

        {/* Results */}
        <div className="space-y-4">
          <Inset className="p-4 sm:p-5">
            <Timeline
              input={{ x, y, z }}
              currentYear={year}
              policy={policy ? [{ years: 2030 - year, label: "2030" }, { years: 2035 - year, label: "2035" }] : []}
            />
            {policy ? (
              <p className="mt-3 text-xs text-muted-foreground">
                Ticks mark the dates in the NIST IR 8547 initial public draft (November 2024): quantum-vulnerable public-key algorithms deprecated after 2030 and disallowed after 2035. They are
                policy dates, not a CRQC forecast. Check the current version of the document.
              </p>
            ) : null}
          </Inset>

          <motion.div
            key={result.urgency}
            initial={reduce ? false : { opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.26, ease: EASE }}
            className="rounded-2xl border border-border/60 bg-surface-2 p-4"
          >
            <div className="flex flex-wrap items-center gap-3" aria-live="polite" aria-atomic="true">
              <span className="text-sm text-muted-foreground">Urgency</span>
              <StatusPill tone={look.tone} icon={Icon} className="px-3 py-1 text-sm">
                <span data-testid="urgency">{URGENCY_LABEL[result.urgency]}</span>
              </StatusPill>
              <span className="font-mono text-sm tabular text-muted-foreground">
                X + Y = {result.required} {result.exposed ? ">" : "≤"} Z = {z}
              </span>
            </div>
            <p className="mt-2 text-sm" data-testid="urgency-text">
              {look.text}
            </p>
            <p className="mt-1 text-xs text-muted-foreground">{result.reason}</p>
          </motion.div>

          <div>
            <h3 className="flex flex-wrap items-center gap-2 text-base">
              {info.label}
              <span className="text-sm font-normal text-muted-foreground">· {info.summary}</span>
            </h3>
            <p className="mt-1.5 max-w-[70ch] text-sm leading-relaxed text-muted-foreground">{info.detail}</p>
            {!result.quantumRelevant && result.exposed ? (
              <p className="mt-1.5 text-xs text-muted-foreground">
                X + Y exceeds Z here, but that only matters for algorithms a quantum computer is known to weaken. For this one it does not change the urgency.
              </p>
            ) : null}
          </div>
        </div>
      </div>

      <ExplainPanel title="How the urgency level is computed" defaultOpen className="mt-6">
        <ol className="list-decimal space-y-1.5 pl-5">
          {URGENCY_RULES.map((r) => (
            <li key={r}>{r}</li>
          ))}
        </ol>
      </ExplainPanel>
    </Panel>
  );
}
