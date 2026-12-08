"use client";

import { useEffect } from "react";
import { PageHeader } from "@/components/lz/PageHeader";
import { ErrorState } from "@/components/lz/states";

export default function RouteError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  useEffect(() => {
    console.error(error);
  }, [error]);

  return (
    <>
      <PageHeader title="This page failed to load" description="The rest of LatticeZero is still available from the sidebar." />
      <ErrorState
        title="The page hit an error"
        message="An unexpected error stopped this page from rendering. Retry, or open another page from the sidebar."
        onRetry={reset}
        retryLabel="Reload this page"
      />
    </>
  );
}
