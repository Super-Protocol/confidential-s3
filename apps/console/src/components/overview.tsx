import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@confidential-router/ui/components/card';
import { CodeBlock } from '@confidential-router/ui/components/code-block';
import type * as React from 'react';
import type { Bucket, ServiceAccount } from '../lib/types';
import { BUCKET_MODES } from './buckets/bucket-modes';

export interface OverviewProps {
  buckets: Bucket[];
  accounts: ServiceAccount[];
  storageCount: number;
  /** Where an S3 client should point. Null when the chart has not told the console. */
  s3Endpoint: string | null;
}

function Stat({ label, value, hint }: { label: string; value: React.ReactNode; hint?: string }) {
  return (
    <Card>
      <CardHeader>
        <CardDescription>{label}</CardDescription>
        <CardTitle className="font-semibold text-2xl tabular-nums">{value}</CardTitle>
      </CardHeader>
      {hint ? <CardContent className="text-muted-foreground text-sm">{hint}</CardContent> : null}
    </Card>
  );
}

/**
 * The landing screen: how much is here, and how to point a client at it.
 *
 * The connection snippet is the console's main job on this page — everything else is
 * one navigation away, but a user who has just created their first key needs the
 * endpoint, and nothing else on the deployment tells them.
 */
export function Overview({ buckets, accounts, storageCount, s3Endpoint }: OverviewProps) {
  const byMode = BUCKET_MODES.map((mode) => ({
    ...mode,
    count: buckets.filter((bucket) => bucket.mode === mode.id).length,
  }));

  return (
    <div className="flex flex-col gap-6">
      <div className="grid gap-4 sm:grid-cols-3">
        <Stat
          label="Buckets"
          value={buckets.length}
          hint={byMode
            .filter((mode) => mode.count > 0)
            .map((mode) => `${mode.count} ${mode.name.toLowerCase()}`)
            .join(' · ')}
        />
        <Stat
          label="Access keys"
          value={accounts.length}
          hint={`${accounts.filter((account) => account.enabled).length} enabled`}
        />
        <Stat label="Back storages" value={storageCount} hint="Registered external endpoints" />
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Connect an S3 client</CardTitle>
          <CardDescription>
            Plain S3, path-style addressing. Any SDK or <span className="font-mono">aws s3</span> works — the
            confidential part is where the bytes land, not how they are asked for.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {s3Endpoint ? (
            <CodeBlock
              title="aws-cli"
              copyLabel="Copy the aws-cli example"
              code={[
                'export AWS_ACCESS_KEY_ID=…      # from Access keys',
                'export AWS_SECRET_ACCESS_KEY=…  # shown once, when the key is issued',
                '',
                `aws --endpoint-url ${s3Endpoint} s3 ls s3://${buckets[0]?.name ?? 'your-bucket'}/`,
              ].join('\n')}
            />
          ) : (
            <p className="text-muted-foreground text-sm">
              This deployment has not been told its public S3 endpoint. It is the hostname the chart publishes for the
              gateway; set <span className="font-mono">S3_PUBLIC_ENDPOINT</span> on the console to show it here.
            </p>
          )}
          <p className="text-muted-foreground text-sm">
            A key reaches only the buckets it has been granted, and — once confinement is configured — only from a
            caller whose attestation matches.
          </p>
        </CardContent>
      </Card>
    </div>
  );
}
