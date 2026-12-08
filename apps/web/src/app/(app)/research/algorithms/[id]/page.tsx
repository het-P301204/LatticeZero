import type { Metadata } from "next";
import { AlgorithmDetail } from "@/components/research/AlgorithmDetail";

export const metadata: Metadata = { title: "Algorithm reference" };

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return <AlgorithmDetail id={decodeURIComponent(id)} />;
}
