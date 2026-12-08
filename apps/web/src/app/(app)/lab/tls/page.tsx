import type { Metadata } from "next";
import { TlsWorkbench } from "@/components/lab/TlsWorkbench";
import { PageHeader } from "@/components/lz/PageHeader";
import { Reveal } from "@/components/lz/motion";

export const metadata: Metadata = { title: "Hybrid TLS lab" };

export default function Page() {
  return (
    <>
      <PageHeader
        title="Hybrid TLS lab"
        description="Run real TLS 1.3 handshakes against local servers and compare classical and hybrid key exchange."
      />
      <Reveal delay={0.05}>
        <TlsWorkbench />
      </Reveal>
    </>
  );
}
