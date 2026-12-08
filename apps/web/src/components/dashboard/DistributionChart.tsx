"use client";

import { Bar, BarChart, Cell, LabelList, ResponsiveContainer, XAxis, YAxis } from "recharts";
import { ChartFrame } from "@/components/lz/ChartFrame";
import { BANDS } from "@/components/assess/meta";
import type { Dashboard } from "@/lib/api/types";

const RAMP = [0.3, 0.45, 0.62, 0.8, 1];

/** Readiness score distribution over the five bands (horizontal bars, band names as axis text). */
export function DistributionChart({ distribution, flat }: { distribution: Dashboard["score_distribution"]; flat?: boolean }) {
  const data = BANDS.map((b, i) => {
    const hit = distribution.find((d) => d.band === b.id);
    return { band: hit?.label ?? b.label, range: `${b.range[0]}–${b.range[1]}`, count: hit?.count ?? 0, opacity: RAMP[i] };
  });
  return (
    <ChartFrame
      title="Readiness score distribution"
      description="How many completed assessments fall in each band."
      height={250}
      className={flat ? "rounded-none border-0 bg-transparent p-0" : undefined}
      table={{
        columns: ["Band", "Score range", "Assessments"],
        rows: data.map((d) => [d.band, d.range, d.count]),
        caption: "Counts of completed assessments per readiness band.",
      }}
    >
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical" margin={{ top: 4, right: 32, bottom: 4, left: 0 }}>
          <XAxis type="number" hide allowDecimals={false} domain={[0, (max: number) => Math.max(max, 1)]} />
          <YAxis
            type="category"
            dataKey="band"
            width={132}
            tickLine={false}
            axisLine={false}
            tick={{ fill: "var(--muted-foreground)", fontSize: 12 }}
          />
          <Bar dataKey="count" radius={[0, 999, 999, 0]} barSize={18} isAnimationActive>
            {data.map((d) => (
              <Cell key={d.band} fill="var(--chart-1)" fillOpacity={d.opacity} />
            ))}
            <LabelList dataKey="count" position="right" fill="var(--foreground)" fontSize={12} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </ChartFrame>
  );
}
