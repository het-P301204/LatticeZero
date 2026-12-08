import type { Metadata } from "next";
import { FilesWorkbench } from "@/components/lab/FilesWorkbench";
import { PageHeader } from "@/components/lz/PageHeader";
import { Reveal } from "@/components/lz/motion";

export const metadata: Metadata = { title: "File encryption" };

export default function Page() {
  return (
    <>
      <PageHeader
        title="File encryption"
        description="Encrypt files to an ML-KEM public key, decrypt them again, or open a package to see how it is built."
      />
      <Reveal delay={0.05}>
        <FilesWorkbench />
      </Reveal>
    </>
  );
}
