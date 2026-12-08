"use client";

import { ChevronDown, ExternalLink, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { ConfidenceBadge, SeverityBadge } from "@/components/lz/badges";
import { Panel } from "@/components/lz/Panel";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import type { Finding, Severity } from "@/lib/api/types";
import { cn } from "@/lib/utils";

const ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];
const LABEL: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };

export function FindingsList({ findings }: { findings: Finding[] }) {
  const [filter, setFilter] = useState<Severity | "all">("all");
  const counts = ORDER.map((s) => [s, findings.filter((f) => f.severity === s).length] as const);
  const sorted = [...findings].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));
  const shown = filter === "all" ? sorted : sorted.filter((f) => f.severity === filter);

  return (
    <Panel
      title="Findings"
      description="Technical observations with the evidence behind each one. Severity is shown as text and icon."
      actions={
        findings.length > 0 ? (
          <div role="group" aria-label="Filter findings by severity" className="flex flex-wrap gap-1.5">
            <FilterChip active={filter === "all"} onClick={() => setFilter("all")}>
              All ({findings.length})
            </FilterChip>
            {counts
              .filter(([, n]) => n > 0)
              .map(([s, n]) => (
                <FilterChip key={s} active={filter === s} onClick={() => setFilter(s)}>
                  {LABEL[s]} ({n})
                </FilterChip>
              ))}
          </div>
        ) : null
      }
    >
      {findings.length === 0 ? (
        <p className="flex items-center gap-2 text-sm text-muted-foreground">
          <ShieldCheck className="size-4 text-success" aria-hidden />
          No findings were raised for the tested conditions.
        </p>
      ) : (
        <ul className="space-y-3" aria-live="polite">
          {shown.map((f) => (
            <li key={f.id}>
              <FindingItem finding={f} />
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

function FilterChip({ active, onClick, children }: { active: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      aria-pressed={active}
      onClick={onClick}
      className={cn(
        "min-h-11 rounded-full border px-3.5 text-sm transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring sm:min-h-9",
        active ? "border-primary/50 bg-primary/15 font-medium text-primary-text" : "border-border bg-surface-2 text-muted-foreground hover:text-foreground",
      )}
    >
      {children}
    </button>
  );
}

function FindingItem({ finding: f }: { finding: Finding }) {
  const [open, setOpen] = useState(false);
  return (
    <Collapsible open={open} onOpenChange={setOpen} className="rounded-2xl border bg-surface-2/50">
      <CollapsibleTrigger className="flex min-h-14 w-full items-start gap-3 rounded-2xl p-4 text-left focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring">
        <span className="min-w-0 flex-1 space-y-2">
          <span className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={f.severity} />
            <span className="font-mono text-xs text-muted-foreground">{f.id}</span>
            <ConfidenceBadge confidence={f.confidence} />
          </span>
          <span className="block font-medium">{f.title}</span>
        </span>
        <ChevronDown aria-hidden className={cn("mt-1 size-4 shrink-0 text-muted-foreground transition-transform duration-200", open && "rotate-180")} />
      </CollapsibleTrigger>
      <CollapsibleContent className="overflow-hidden data-open:animate-collapsible-down data-closed:animate-collapsible-up">
        <div className="space-y-4 px-4 pb-4 text-sm">
          <p className="max-w-[75ch] text-muted-foreground">{f.description}</p>
          {f.evidence.length > 0 ? (
            <div>
              <h4 className="mb-1.5 text-sm font-medium">Evidence</h4>
              <dl className="grid grid-cols-1 gap-x-4 gap-y-1.5 rounded-xl bg-surface-2 p-3 sm:grid-cols-[minmax(0,12rem)_1fr]">
                {f.evidence.map((e, i) => (
                  <div key={`${e.label}-${i}`} className="contents">
                    <dt className="text-muted-foreground">{e.label}</dt>
                    <dd className="font-mono text-xs break-all sm:text-sm">{e.value}</dd>
                  </div>
                ))}
              </dl>
            </div>
          ) : null}
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div>
              <h4 className="mb-1 text-sm font-medium">Business impact</h4>
              <p className="text-muted-foreground">{f.business_impact}</p>
            </div>
            <div>
              <h4 className="mb-1 text-sm font-medium">Remediation</h4>
              <p className="text-muted-foreground">{f.remediation}</p>
            </div>
          </div>
          {f.references.length > 0 ? (
            <div>
              <h4 className="mb-1 text-sm font-medium">References</h4>
              <ul className="space-y-1">
                {f.references.map((r) => (
                  <li key={r.url}>
                    <a
                      href={r.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex min-h-8 items-center gap-1.5 text-accent underline-offset-4 hover:underline"
                    >
                      {r.label}
                      <ExternalLink className="size-3.5" aria-hidden />
                      <span className="sr-only">(opens in a new tab)</span>
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </div>
      </CollapsibleContent>
    </Collapsible>
  );
}
