'use client';

import { Button } from '@confidential-router/ui/components/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@confidential-router/ui/components/dialog';
import { Trash2 } from 'lucide-react';
import * as React from 'react';
import { toast } from 'sonner';
import { IDLE } from '../../lib/form';
import type { Bucket, StorageObject, UserRole } from '../../lib/types';
import { ConfirmAction } from '../confirm-action';
import { FormMessage } from '../form-message';
import { SubmitButton } from '../submit-button';
import { deleteObjectsAction } from './actions';
import { canBypass, isProtected, modeLimitation, refusalReason } from './object-lock';

export interface DeleteObjectButtonProps {
  bucket: Bucket;
  object: StorageObject;
  role: UserRole;
}

/**
 * Delete an object — or say why it will not be deleted.
 *
 * ADR-002 §7 makes the data plane's answer to this an opaque `403 AccessDenied` on
 * purpose: an S3 caller must not be able to use the error as a map of which objects are
 * under retention and until when. The console authenticates a human against the control
 * plane, which may read the lock, so this is where the reason belongs — before the
 * request rather than after a refusal nobody can interpret.
 *
 * The pre-check is guidance, not enforcement. A lock set since the page was rendered is
 * still enforced by the gateway, and the control plane turns that refusal into the same
 * sentence; nothing here is the thing that protects the object.
 */
export function DeleteObjectButton({ bucket, object, role }: DeleteObjectButtonProps) {
  if (!isProtected(object.lock)) {
    return (
      <ConfirmAction
        action={deleteObjectsAction}
        fields={{ bucketId: bucket.id, key: object.key }}
        title={`Delete ${object.name}?`}
        description={
          bucket.objectLockEnabled
            ? 'The object is removed from the bucket. This deployment keeps one version per key, so the delete is permanent — there is no delete marker to restore it from.'
            : 'The object is removed from the bucket. There is no versioning in this deployment, so it cannot be restored.'
        }
        confirmLabel="Delete object"
        pendingLabel="Deleting…"
        successMessage={`Deleted ${object.name}.`}
        trigger={
          <Button variant="ghost" size="icon" aria-label={`Delete ${object.name}`}>
            <Trash2 className="size-4" aria-hidden="true" />
          </Button>
        }
      />
    );
  }

  return <LockedDelete bucket={bucket} object={object} role={role} />;
}

/**
 * The refusal, and — for an admin facing a GOVERNANCE retention — the override.
 *
 * The override is a disclosure that has to be opened, not a checkbox beside Delete. It
 * is a different act from deleting an unlocked object: it is signed with a credential
 * issued for nothing else, and the grant that makes it possible comes into existence the
 * first time it is used.
 */
function LockedDelete({ bucket, object, role }: DeleteObjectButtonProps) {
  const [open, setOpen] = React.useState(false);
  const [state, submit] = React.useActionState(deleteObjectsAction, IDLE);
  const lock = object.lock;
  const limitation = modeLimitation(bucket);

  React.useEffect(() => {
    if (state.status === 'ok') {
      setOpen(false);
      toast.success(`Deleted ${object.name}.`);
    }
  }, [state, object.name]);

  if (!lock) return null;

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button variant="ghost" size="icon" aria-label={`Delete ${object.name}`}>
          <Trash2 className="size-4" aria-hidden="true" />
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{object.name} is locked</DialogTitle>
          <DialogDescription>{refusalReason(lock, role)}</DialogDescription>
        </DialogHeader>

        <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto pr-1">
          {canBypass(lock, role) ? (
            <details className="rounded-md border border-warning/40 bg-warning/5 p-3">
              <summary className="cursor-pointer font-medium text-sm">Override the retention and delete</summary>
              <form action={submit} className="mt-3 flex flex-col gap-3">
                <input type="hidden" name="bucketId" value={bucket.id} />
                <input type="hidden" name="key" value={object.key} />
                <input type="hidden" name="bypassGovernance" value="true" />
                <p className="text-muted-foreground text-xs">
                  This destroys the object before the date its retention names. The delete is permanent — one version
                  per key, and no delete marker to restore from.
                </p>
                <FormMessage error={state.error} />
                <SubmitButton size="sm" variant="destructive" pendingLabel="Deleting…">
                  Bypass retention and delete
                </SubmitButton>
              </form>
            </details>
          ) : (
            <FormMessage error={state.error} />
          )}

          {limitation ? <p className="text-muted-foreground text-xs">{limitation}</p> : null}
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => setOpen(false)}>
            Cancel
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
