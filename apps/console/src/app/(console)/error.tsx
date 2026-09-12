'use client';

import { ErrorState } from '@confidential-router/ui/components/error-state';

/**
 * Any screen whose data could not be loaded.
 *
 * `error.digest` and nothing else: a server error's message is written for a log, and
 * may carry an internal hostname or the shape of a query. The digest is what makes a
 * report from a user findable in the control plane's logs.
 */
export default function ConsoleError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  return (
    <ErrorState
      title="This screen could not be loaded"
      description="The control plane did not answer, or answered with something this console could not use."
      detail={error.digest}
      onRetry={reset}
    />
  );
}
