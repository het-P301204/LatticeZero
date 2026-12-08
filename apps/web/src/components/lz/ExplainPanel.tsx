"use client";

import { ChevronDown } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { cn } from "@/lib/utils";

interface ExplainPanelProps {
  /** Trigger text. Defaults to "What happened". */
  title?: string;
  /** Start expanded. */
  defaultOpen?: boolean;
  className?: string;
  children: ReactNode;
}

/** Expandable educational note. The chevron rotates; content height animates. */
export function ExplainPanel({ title = "What happened", defaultOpen = false, className, children }: ExplainPanelProps) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <Collapsible open={open} onOpenChange={setOpen} className={cn("rounded-2xl bg-surface-2/70", className)}>
      <CollapsibleTrigger className="flex min-h-11 w-full items-center justify-between gap-2 rounded-2xl px-3.5 text-left text-sm font-medium text-muted-foreground transition-colors hover:text-foreground">
        {title}
        <ChevronDown
          aria-hidden
          className={cn("size-4 shrink-0 transition-transform duration-200 ease-out-quint", open && "rotate-180")}
        />
      </CollapsibleTrigger>
      <CollapsibleContent className="overflow-hidden data-open:animate-collapsible-down data-closed:animate-collapsible-up">
        <div className="max-w-[75ch] space-y-2 px-3.5 pb-3.5 text-sm leading-relaxed text-muted-foreground">{children}</div>
      </CollapsibleContent>
    </Collapsible>
  );
}
