"use client";

import { Table2 } from "lucide-react";
import { useId, useState, type ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cn } from "@/lib/utils";

export interface ChartLegendItem {
  label: string;
  /** CSS colour, ideally a token such as `var(--chart-1)`. */
  color: string;
}

export interface ChartTable {
  /** Column headings; the first column labels each row. */
  columns: string[];
  rows: (string | number | null)[][];
  caption?: string;
}

interface ChartFrameProps {
  title: string;
  description?: string;
  legend?: ChartLegendItem[];
  /** Data behind the chart. Enables the "Show data table" toggle (required for accessibility). */
  table: ChartTable;
  /** Chart height in px. Default 280. */
  height?: number;
  /** Extra controls in the header. */
  actions?: ReactNode;
  className?: string;
  /** A Recharts chart wrapped in `ResponsiveContainer width="100%" height="100%"`. */
  children: ReactNode;
}

/**
 * Chart container: title, legend, and a toggle that swaps the chart for an
 * equivalent data table so values are available as text.
 */
export function ChartFrame({ title, description, legend, table, height = 280, actions, className, children }: ChartFrameProps) {
  const [showTable, setShowTable] = useState(false);
  const uid = useId();
  const titleId = `${uid}-title`;
  const bodyId = `${uid}-body`;

  return (
    <figure className={cn("rounded-[20px] border bg-surface p-5", className)} aria-labelledby={titleId}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <figcaption id={titleId} className="font-display text-[1.125rem] leading-snug font-semibold tracking-[-0.02em]">
            {title}
          </figcaption>
          {description ? <p className="mt-1 max-w-[65ch] text-sm text-muted-foreground">{description}</p> : null}
        </div>
        <div className="flex items-center gap-2">
          {actions}
          <Button
            type="button"
            variant="outline"
            size="sm"
            aria-pressed={showTable}
            aria-controls={bodyId}
            onClick={() => setShowTable((s) => !s)}
          >
            <Table2 className="size-4" aria-hidden />
            {showTable ? "Show chart" : "Show data table"}
          </Button>
        </div>
      </div>

      {legend && legend.length > 0 ? (
        <ul className="mt-3 flex flex-wrap gap-x-4 gap-y-1.5 text-sm" aria-label="Legend">
          {legend.map((item) => (
            <li key={item.label} className="flex items-center gap-2 text-muted-foreground">
              <span aria-hidden className="size-2.5 rounded-full" style={{ background: item.color }} />
              {item.label}
            </li>
          ))}
        </ul>
      ) : null}

      <div id={bodyId} className="mt-4">
        {showTable ? (
          <div className="scrollbar-thin max-h-[22rem] overflow-auto rounded-2xl border">
            <Table>
              <TableHeader>
                <TableRow>
                  {table.columns.map((c) => (
                    <TableHead key={c} scope="col" className="whitespace-nowrap">
                      {c}
                    </TableHead>
                  ))}
                </TableRow>
              </TableHeader>
              <TableBody>
                {table.rows.map((row, i) => (
                  <TableRow key={i}>
                    {row.map((cell, j) =>
                      j === 0 ? (
                        <TableHead key={j} scope="row" className="font-medium whitespace-nowrap text-foreground">
                          {cell ?? "—"}
                        </TableHead>
                      ) : (
                        <TableCell key={j} className="font-mono tabular">
                          {cell ?? "—"}
                        </TableCell>
                      ),
                    )}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            {table.caption ? <p className="border-t px-3 py-2 text-xs text-muted-foreground">{table.caption}</p> : null}
          </div>
        ) : (
          <div style={{ height }} className="w-full">
            {children}
          </div>
        )}
      </div>
    </figure>
  );
}
