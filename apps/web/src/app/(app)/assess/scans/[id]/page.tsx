import type { Metadata } from "next";
import { ScanView } from "@/components/assess/ScanView";

export const metadata: Metadata = { title: "Scan result" };

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return <ScanView id={id} />;
}
