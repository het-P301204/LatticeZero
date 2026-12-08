import type { Metadata } from "next";
import { PageHeader } from "@/components/lz/PageHeader";
import { Reveal } from "@/components/lz/motion";
import { MoscaSimulator } from "@/components/threats/MoscaSimulator";
import { ThreatSections } from "@/components/threats/ThreatSections";

export const metadata: Metadata = { title: "Quantum threat simulator" };

export default function Page() {
  return (
    <>
      <PageHeader
        title="Quantum threat simulator"
        description="See which algorithms a quantum computer breaks and which only lose security margin."
      />
      <Reveal delay={0.05} className="space-y-6">
        <p className="max-w-[75ch] rounded-2xl border border-accent/30 bg-accent/8 px-4 py-3 text-sm text-muted-foreground">
          This is an educational simulation, not a prediction. It cannot tell you when a cryptographically relevant quantum computer might exist, and neither can anyone else with
          certainty. You choose the assumption; the page shows what follows from it.
        </p>
        <MoscaSimulator />
        <ThreatSections />
      </Reveal>
    </>
  );
}
