import type { Metadata } from "next";
import { ScanForm } from "@/components/assess/ScanForm";
import { PageHeader } from "@/components/lz/PageHeader";

export const metadata: Metadata = { title: "Website scanner" };

export default function Page() {
  return (
    <>
      <PageHeader
        title="Website scanner"
        description="Check which key exchange a website negotiates and how ready its TLS setup is for post-quantum."
      />
      <ScanForm />
    </>
  );
}
