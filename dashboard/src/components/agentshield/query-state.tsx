import { TriangleAlert } from "lucide-react";
import type { ReactNode } from "react";

import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";

interface QueryLike<T> {
  data: T | undefined;
  error: Error | null;
  refetch: () => unknown;
}

/** Loading, failure and stale-data states shared by every data view. */
export function QueryState<T>({
  query,
  children,
}: {
  query: QueryLike<T>;
  children: (data: T) => ReactNode;
}) {
  const { data, error, refetch } = query;

  const problem = error ? (
    <div role="alert" className="flex flex-wrap items-center gap-3 rounded-xl border border-block/40 bg-block/10 p-4 text-sm">
      <TriangleAlert className="size-5 shrink-0 text-block" aria-hidden />
      <p className="min-w-0 flex-1">
        {error.message}{" "}
        <span className="text-muted-foreground">
          {data === undefined
            ? "No data is shown, and no decision is assumed."
            : "Showing the last data received."}
        </span>
      </p>
      <Button size="sm" variant="outline" onClick={() => void refetch()}>
        Retry
      </Button>
    </div>
  ) : null;

  if (data === undefined) {
    return (
      problem ?? (
        <div className="space-y-3" aria-busy="true" aria-label="Loading">
          <Skeleton className="h-10 w-full" />
          <Skeleton className="h-32 w-full" />
          <Skeleton className="h-10 w-2/3" />
        </div>
      )
    );
  }

  return (
    <div className="space-y-3">
      {problem}
      {children(data)}
    </div>
  );
}
