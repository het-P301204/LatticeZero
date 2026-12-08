import type { Metadata } from "next";
import { Suspense } from "react";
import { ReadinessView } from "@/components/assess/ReadinessView";
import { PageHeader } from "@/components/lz/PageHeader";

export const metadata: Metadata = { title: "Quantum readiness" };

export default function Page() {
  return (
    <Suspense fallback={<PageHeader title="Quantum readiness" description="Loading." />}>
      <ReadinessView />
    </Suspense>
  );
}
