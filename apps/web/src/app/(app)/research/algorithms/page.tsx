import type { Metadata } from "next";
import { PageHeader } from "@/components/lz/PageHeader";
import { Reveal } from "@/components/lz/motion";
import { AlgorithmExplorer } from "@/components/research/AlgorithmExplorer";

export const metadata: Metadata = { title: "Algorithm explorer" };

export default function Page() {
  return (
    <>
      <PageHeader
        title="Algorithm explorer"
        description="Reference for the NIST post-quantum standards and the classical algorithms they replace."
      />
      <Reveal delay={0.05}>
        <AlgorithmExplorer />
      </Reveal>
    </>
  );
}
