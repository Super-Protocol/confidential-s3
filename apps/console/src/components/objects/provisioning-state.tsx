'use client';

import { Button } from '@confidential-router/ui/components/button';
import { EmptyState } from '@confidential-router/ui/components/empty-state';
import { LoaderCircle, RotateCcw } from 'lucide-react';
import { useRouter } from 'next/navigation';
import * as React from 'react';

/**
 * How often to ask the server for the listing again.
 *
 * Comfortably inside the gateway's default cache TTL of five seconds, so a reader who
 * has just created a bucket sees the file browser appear on its own without having
 * touched anything.
 */
const RETRY_EVERY_MS = 2_500;

export interface ProvisioningStateProps {
  bucketName: string;
}

/**
 * What a bucket's page shows while the data plane has not picked the bucket up yet.
 *
 * The gateway learns about a new bucket, and about the console's grant on it, from
 * caches that nothing clears before their TTL, so for a few seconds after a bucket is
 * created its first listing comes back refused. The control plane recognises that window
 * and says so (`GATEWAY_SYNC_PENDING`); this is the screen that belongs to it. Before
 * SUP-1010 the page quoted the data plane instead — "the storage gateway refused the
 * request (AccessDenied)" — which is the one answer that sends an operator looking for a
 * permission problem that does not exist.
 *
 * It refreshes itself rather than waiting to be clicked — on an interval and not once,
 * because a refresh that finds the gateway still behind re-renders this same screen and
 * a single timer would have been spent. The loop cannot run away: the window the control
 * plane classifies is bounded by the gateway's TTL, so a bucket that is genuinely
 * refused stops rendering this screen and renders the refusal instead.
 */
export function ProvisioningState({ bucketName }: ProvisioningStateProps) {
  const router = useRouter();

  React.useEffect(() => {
    const timer = setInterval(() => router.refresh(), RETRY_EVERY_MS);
    return () => clearInterval(timer);
  }, [router]);

  return (
    <EmptyState
      role="status"
      aria-live="polite"
      icon={<LoaderCircle className="size-5 animate-spin" aria-hidden="true" />}
      title="This bucket is still being provisioned"
      description={
        <>
          <span className="font-mono">{bucketName}</span> exists and your access to it is in place — the storage gateway
          picks both up within a few seconds. This page is retrying on its own.
        </>
      }
      action={
        <Button variant="outline" size="sm" onClick={() => router.refresh()}>
          <RotateCcw aria-hidden="true" />
          Try again
        </Button>
      }
    />
  );
}
