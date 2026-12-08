import type { Metadata } from "next";
import { EncryptionWorkbench } from "@/components/lab/EncryptionWorkbench";
import { PageHeader } from "@/components/lz/PageHeader";
import { Reveal } from "@/components/lz/motion";

export const metadata: Metadata = { title: "PQC encryption" };

export default function Page() {
  return (
    <>
      <PageHeader
        title="PQC encryption"
        description="Encrypt a message with ML-KEM and AES-256-GCM, then decrypt it and see every step with real timings."
      />
      <Reveal delay={0.05}>
        <EncryptionWorkbench />
      </Reveal>
    </>
  );
}
