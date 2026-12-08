import type { Metadata } from "next";
import { PageHeader } from "@/components/lz/PageHeader";
import { GettingStarted } from "@/components/resources/GettingStarted";

export const metadata: Metadata = { title: "Getting started" };

export default function Page() {
  return (
    <>
      <PageHeader
        title="Getting started"
        description="A short path through the lab: check the engine, then try each part. Each step says whether it is a real operation or an illustration."
      />
      <GettingStarted />
    </>
  );
}
