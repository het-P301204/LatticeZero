import { CopyButton } from "@/components/lz";
import { cn } from "@/lib/utils";

/** Mono block for commands and short snippets, with a copy button. Never for decoration. */
export function CodeBlock({ code, label, className }: { code: string; label: string; className?: string }) {
  return (
    <div className={cn("rounded-2xl border border-border/60 bg-surface-2", className)}>
      <div className="flex items-center justify-between gap-2 px-4 pt-2.5">
        <span className="text-sm text-muted-foreground">{label}</span>
        <CopyButton value={code} aria-label={`Copy ${label}`} />
      </div>
      <pre tabIndex={0} aria-label={label} className="scrollbar-thin overflow-x-auto px-4 pt-1 pb-4 font-mono text-[13px] leading-relaxed tabular">
        <code>{code}</code>
      </pre>
    </div>
  );
}

export function ExternalLink({ href, children }: { href: string; children: React.ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" className="text-accent underline underline-offset-4 hover:text-foreground">
      {children}
      <span className="sr-only"> (opens in a new tab)</span>
    </a>
  );
}
