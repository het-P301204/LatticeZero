import type { Metadata } from "next";
import { ReportBuilder } from "@/components/assess/ReportBuilder";

export const metadata: Metadata = { title: "Reports" };

export default function Page() {
  return <ReportBuilder />;
}
