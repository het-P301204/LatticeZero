import type { Metadata } from "next";
import { SignaturesWorkbench } from "@/components/lab/SignaturesWorkbench";
import { PageHeader } from "@/components/lz/PageHeader";
import { Reveal } from "@/components/lz/motion";

export const metadata: Metadata = { title: "Digital signatures" };

export default function Page() {
  return (
    <>
      <PageHeader
        title="Digital signatures"
        description="Sign and verify with ML-DSA, SLH-DSA or classical schemes, break a signature on purpose, and compare real sizes and timings."
      />
      <Reveal delay={0.05}>
        <SignaturesWorkbench />
      </Reveal>
    </>
  );
}
