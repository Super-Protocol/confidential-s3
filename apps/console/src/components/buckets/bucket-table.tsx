import { Badge } from '@confidential-router/ui/components/badge';
import { Button } from '@confidential-router/ui/components/button';
import { EmptyState } from '@confidential-router/ui/components/empty-state';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@confidential-router/ui/components/table';
import { Boxes, Trash2 } from 'lucide-react';
import Link from 'next/link';
import { formatDate } from '../../lib/format';
import type { BackStorage, Bucket } from '../../lib/types';
import { ConfirmAction } from '../confirm-action';
import { deleteBucketAction } from './actions';
import { BucketModeBadge } from './bucket-modes';

export interface BucketTableProps {
  buckets: Bucket[];
  storages: BackStorage[];
}

export function BucketTable({ buckets, storages }: BucketTableProps) {
  if (buckets.length === 0) {
    return (
      <EmptyState
        icon={<Boxes className="size-5" aria-hidden="true" />}
        title="No buckets yet"
        description="A bucket is where objects live. Internal mode needs nothing registered first — create one and upload a file."
      />
    );
  }

  const storageName = (id: string | null) => storages.find((storage) => storage.id === id)?.name ?? id ?? '—';

  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Name</TableHead>
          <TableHead>Mode</TableHead>
          <TableHead>Backend</TableHead>
          <TableHead>Created</TableHead>
          <TableHead className="w-0" />
        </TableRow>
      </TableHeader>
      <TableBody>
        {buckets.map((bucket) => (
          <TableRow key={bucket.id}>
            <TableCell>
              <Link
                href={`/buckets/${bucket.id}`}
                className="font-medium font-mono text-sm underline-offset-4 hover:underline"
              >
                {bucket.name}
              </Link>
            </TableCell>
            <TableCell>
              <span className="flex flex-wrap items-center gap-1.5">
                <BucketModeBadge mode={bucket.mode} />
                {/* Whether a bucket can hold a retention at all is fixed at creation, so
                    it belongs in the list beside the mode rather than one click in. */}
                {bucket.objectLockEnabled ? <Badge variant="success">Lock</Badge> : null}
              </span>
            </TableCell>
            <TableCell className="text-muted-foreground text-sm">
              {bucket.mode === 'internal' ? (
                'Built-in engine'
              ) : (
                <span className="flex flex-col">
                  <span>{storageName(bucket.backStorageId)}</span>
                  <span className="font-mono text-xs">{bucket.backendBucket}</span>
                </span>
              )}
            </TableCell>
            <TableCell className="text-muted-foreground text-sm">{formatDate(bucket.createdAt)}</TableCell>
            <TableCell>
              <ConfirmAction
                action={deleteBucketAction}
                fields={{ bucketId: bucket.id }}
                title={`Delete ${bucket.name}?`}
                description={
                  bucket.mode === 'external_encrypted'
                    ? 'Deleting an encrypted bucket destroys its key. The ciphertext survives on the backend and nothing will ever open it again — so this is refused while the index still lists objects.'
                    : bucket.objectLockEnabled
                      ? 'The bucket is removed from this deployment. It is refused while any object in it is still under a retention or a legal hold — a lock one bucket deletion away from gone is not a lock.'
                      : 'The bucket is removed from this deployment. Objects already written to it are not deleted by this action.'
                }
                confirmLabel="Delete bucket"
                pendingLabel="Deleting…"
                successMessage={`Bucket ${bucket.name} deleted.`}
                trigger={
                  <Button variant="ghost" size="icon" aria-label={`Delete ${bucket.name}`}>
                    <Trash2 className="size-4" aria-hidden="true" />
                  </Button>
                }
              />
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
