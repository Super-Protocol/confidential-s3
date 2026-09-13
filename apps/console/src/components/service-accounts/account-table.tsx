import { Badge } from '@confidential-router/ui/components/badge';
import { EmptyState } from '@confidential-router/ui/components/empty-state';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@confidential-router/ui/components/table';
import { KeyRound } from 'lucide-react';
import Link from 'next/link';
import { formatDate } from '../../lib/format';
import type { ServiceAccount } from '../../lib/types';

export function AccountTable({ accounts }: { accounts: ServiceAccount[] }) {
  if (accounts.length === 0) {
    return (
      <EmptyState
        icon={<KeyRound className="size-5" aria-hidden="true" />}
        title="No access keys yet"
        description="An access key is how an S3 client reaches this deployment. Create one, grant it a bucket, and point aws-cli at the endpoint."
      />
    );
  }

  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Name</TableHead>
          <TableHead>Buckets</TableHead>
          <TableHead>Confinement</TableHead>
          <TableHead>Key issued</TableHead>
          <TableHead>Status</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {accounts.map((account) => (
          <TableRow key={account.id}>
            <TableCell>
              <Link href={`/service-accounts/${account.id}`} className="font-medium underline-offset-4 hover:underline">
                {account.name}
              </Link>
              {account.description ? <p className="text-muted-foreground text-xs">{account.description}</p> : null}
            </TableCell>
            <TableCell className="text-muted-foreground text-sm">
              {account.grants.length === 0 ? 'none' : `${account.grants.length} granted`}
            </TableCell>
            <TableCell>
              {/* No policy is the documented default (ADR-001 §8) and an ordinary S3
                  credential — said plainly rather than left as an empty cell. */}
              {account.confinement === null ? (
                <Badge variant="outline">any caller</Badge>
              ) : (
                <Badge variant="brand">attested · {account.confinement.mode}</Badge>
              )}
            </TableCell>
            <TableCell className="text-muted-foreground text-sm">{formatDate(account.keyIssuedAt)}</TableCell>
            <TableCell>
              {account.enabled ? <Badge variant="success">enabled</Badge> : <Badge variant="warning">disabled</Badge>}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
