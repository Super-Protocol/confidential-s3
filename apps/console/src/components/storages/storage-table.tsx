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
import { HardDrive, Pencil, Trash2 } from 'lucide-react';
import { formatDate } from '../../lib/format';
import type { BackStorage } from '../../lib/types';
import { ConfirmAction } from '../confirm-action';
import { deleteStorageAction } from './actions';
import { StorageDialog } from './storage-dialog';

export interface StorageTableProps {
  storages: BackStorage[];
  /** Only an admin may register, edit or remove one (ADR-001 §7). */
  canManage: boolean;
}

export function StorageTable({ storages, canManage }: StorageTableProps) {
  if (storages.length === 0) {
    return (
      <EmptyState
        icon={<HardDrive className="size-5" aria-hidden="true" />}
        title="No back storage registered"
        description={
          canManage
            ? 'Register an S3-compatible endpoint to place external buckets on it. Internal buckets need none of this.'
            : 'An admin registers the endpoints this workspace may use. Internal buckets need none of this.'
        }
      />
    );
  }

  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Name</TableHead>
          <TableHead>Endpoint</TableHead>
          <TableHead>Region</TableHead>
          <TableHead>Access key</TableHead>
          <TableHead>Registered</TableHead>
          {canManage ? <TableHead className="w-0" /> : null}
        </TableRow>
      </TableHeader>
      <TableBody>
        {storages.map((storage) => (
          <TableRow key={storage.id}>
            <TableCell className="font-medium">{storage.name}</TableCell>
            <TableCell className="font-mono text-sm">{storage.endpoint}</TableCell>
            <TableCell className="text-muted-foreground text-sm">
              <span className="flex items-center gap-2">
                {storage.region}
                {storage.forcePathStyle ? <Badge variant="outline">path-style</Badge> : null}
              </span>
            </TableCell>
            {/* Last four characters only. The credential itself is sealed and is
                readable by the gateway alone. */}
            <TableCell className="font-mono text-muted-foreground text-sm">{storage.accessKeyIdHint}</TableCell>
            <TableCell className="text-muted-foreground text-sm">{formatDate(storage.createdAt)}</TableCell>
            {canManage ? (
              <TableCell>
                <div className="flex items-center justify-end gap-1">
                  <StorageDialog
                    storage={storage}
                    trigger={
                      <Button variant="ghost" size="icon" aria-label={`Edit ${storage.name}`}>
                        <Pencil className="size-4" aria-hidden="true" />
                      </Button>
                    }
                  />
                  <ConfirmAction
                    action={deleteStorageAction}
                    fields={{ storageId: storage.id }}
                    title={`Remove ${storage.name}?`}
                    description="Unregistering is refused while buckets still point at this backend — they would be stranded. The backend itself is untouched."
                    confirmLabel="Remove"
                    pendingLabel="Removing…"
                    successMessage={`${storage.name} removed.`}
                    trigger={
                      <Button variant="ghost" size="icon" aria-label={`Remove ${storage.name}`}>
                        <Trash2 className="size-4" aria-hidden="true" />
                      </Button>
                    }
                  />
                </div>
              </TableCell>
            ) : null}
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
