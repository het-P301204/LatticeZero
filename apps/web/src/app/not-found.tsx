import { Compass } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { BrandLockup } from "@/components/lz/brand";
import { EmptyState } from "@/components/lz/states";
import { buttonVariants } from "@/components/ui/button";

export const metadata: Metadata = { title: "Page not found" };

export default function NotFound() {
  return (
    <main id="main" className="mx-auto flex min-h-dvh max-w-xl flex-col items-center justify-center gap-8 px-4 py-16">
      <BrandLockup size={36} />
      <div className="w-full space-y-4 text-center">
        <h1>Page not found</h1>
        <EmptyState
          icon={Compass}
          title="That address does not exist"
          action={
            <Link href="/" className={buttonVariants()}>
              Go to the dashboard
            </Link>
          }
        >
          Check the address, or use the dashboard to open a page from the sidebar.
        </EmptyState>
      </div>
    </main>
  );
}
