import type { Metadata } from "next";
import { HistoryView } from "@/components/assess/HistoryView";

export const metadata: Metadata = { title: "Scan history" };

export default function Page() {
  return <HistoryView />;
}
