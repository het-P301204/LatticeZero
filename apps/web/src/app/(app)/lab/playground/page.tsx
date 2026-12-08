import type { Metadata } from "next";
import { PageHeader } from "@/components/lz/PageHeader";
import { Reveal } from "@/components/lz/motion";
import { Playground } from "@/components/playground/Playground";

export const metadata: Metadata = { title: "Interactive playground" };

export default function Page() {
  return (
    <>
      <PageHeader
        title="Interactive playground"
        description="Watch Alice and Bob agree on a shared secret, then tamper with a message and see what changes."
      />
      <Reveal delay={0.05}>
        <Playground />
      </Reveal>
    </>
  );
}
