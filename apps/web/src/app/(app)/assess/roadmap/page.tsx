import type { Metadata } from "next";
import { Suspense } from "react";
import { RoadmapView } from "@/components/assess/RoadmapView";
import { PageHeader } from "@/components/lz/PageHeader";

export const metadata: Metadata = { title: "Migration roadmap" };

export default function Page() {
  return (
    <Suspense fallback={<PageHeader title="Migration roadmap" description="Loading." />}>
      <RoadmapView />
    </Suspense>
  );
}
