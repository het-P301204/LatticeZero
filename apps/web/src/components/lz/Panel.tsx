import type { LucideIcon } from "lucide-react";
import { useId, type ElementType, type HTMLAttributes, type ReactNode } from "react";
import { cn } from "@/lib/utils";

interface PanelProps extends Omit<HTMLAttributes<HTMLElement>, "title"> {
  /** Heading shown at the top of the panel (rendered as an `h2`). */
  title?: ReactNode;
  /** Short supporting sentence under the title. */
  description?: ReactNode;
  /** Right-aligned controls in the header (buttons, badges). */
  actions?: ReactNode;
  /** Optional leading icon for the title. */
  icon?: LucideIcon;
  /** Body padding. Use `none` for tables or edge-to-edge content. */
  padding?: "none" | "md" | "lg";
  /** Heading level element for the title. Defaults to `h2`. */
  headingAs?: "h2" | "h3";
  children?: ReactNode;
}

const PADDING = { none: "", md: "p-5", lg: "p-6 sm:p-7" } as const;

/** App panel: `surface` background, 1px border, 20px radius. The primary container for page content. */
export function Panel({
  title,
  description,
  actions,
  icon: Icon,
  padding = "md",
  headingAs: Heading = "h2",
  className,
  children,
  ...rest
}: PanelProps) {
  const id = useId();
  const hasHeader = title || actions || description;
  return (
    <section
      aria-labelledby={title ? id : undefined}
      className={cn("rounded-[20px] border bg-surface text-card-foreground", className)}
      {...rest}
    >
      {hasHeader ? (
        <div className={cn("flex flex-wrap items-start justify-between gap-x-4 gap-y-2", padding === "lg" ? "p-6 pb-0 sm:p-7 sm:pb-0" : "p-5 pb-0")}>
          <div className="min-w-0">
            {title ? (
              <Heading id={id} className="flex items-center gap-2 text-[1.125rem] leading-snug">
                {Icon ? <Icon className="size-[18px] shrink-0 text-primary-text" aria-hidden /> : null}
                {title}
              </Heading>
            ) : null}
            {description ? <p className="mt-1 max-w-[65ch] text-sm text-muted-foreground">{description}</p> : null}
          </div>
          {actions ? <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div> : null}
        </div>
      ) : null}
      <div className={cn(hasHeader && padding !== "none" ? (padding === "lg" ? "p-6 pt-5 sm:p-7 sm:pt-5" : "p-5 pt-4") : PADDING[padding])}>
        {children}
      </div>
    </section>
  );
}

interface InsetProps extends HTMLAttributes<HTMLElement> {
  /** Element to render. Defaults to `div`. */
  as?: ElementType;
  children?: ReactNode;
}

/** Nested well: `surface-2`, 16px radius. For code blocks, grouped fields, results inside a `Panel`. */
export function Inset({ as: Tag = "div", className, children, ...rest }: InsetProps) {
  return (
    <Tag className={cn("rounded-2xl border border-border/60 bg-surface-2 p-4", className)} {...rest}>
      {children}
    </Tag>
  );
}
