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
import { Input } from '@confidential-router/ui/components/input';
import { Label } from '@confidential-router/ui/components/label';
import { Plus } from 'lucide-react';
import * as React from 'react';
import { toast } from 'sonner';
import { IDLE } from '../../lib/form';
import type { BackStorage } from '../../lib/types';
import { FormMessage } from '../form-message';
import { SubmitButton } from '../submit-button';
import { createStorageAction, updateStorageAction } from './actions';

export interface StorageDialogProps {
  /** Absent registers a new backend; present edits that one. */
  storage?: BackStorage;
  trigger?: React.ReactNode;
}

/**
 * Register or edit an external S3 backend.
 *
 * Registration is admin-only and the credentials are write-only: they are sealed under
 * the deployment's master key and no endpoint returns them, so an edit form can offer to
 * replace them but never to show them.
 */
export function StorageDialog({ storage, trigger }: StorageDialogProps) {
  const editing = storage !== undefined;
  const [open, setOpen] = React.useState(false);
  const [state, action] = React.useActionState(editing ? updateStorageAction : createStorageAction, IDLE);

  React.useEffect(() => {
    if (state.status === 'ok') {
      setOpen(false);
      toast.success(editing ? 'Back storage updated.' : 'Back storage registered.');
    }
  }, [state, editing]);

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        {trigger ?? (
          <Button variant="brand">
            <Plus aria-hidden="true" /> Register back storage
          </Button>
        )}
      </DialogTrigger>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{editing ? `Edit ${storage.name}` : 'Register a back storage'}</DialogTitle>
          <DialogDescription>
            An S3-compatible endpoint this workspace may place buckets on. Users pick from this list; only an admin
            registers one.
          </DialogDescription>
        </DialogHeader>

        <form action={action} className="flex flex-col gap-4">
          {editing ? <input type="hidden" name="storageId" value={storage.id} /> : null}

          <div className="flex flex-col gap-2">
            <Label htmlFor="storage-name">Name</Label>
            <Input id="storage-name" name="name" required={!editing} defaultValue={storage?.name} autoComplete="off" />
          </div>
          <div className="flex flex-col gap-2">
            <Label htmlFor="storage-endpoint">Endpoint</Label>
            <Input
              id="storage-endpoint"
              name="endpoint"
              required={!editing}
              defaultValue={storage?.endpoint}
              placeholder="https://s3.example.com"
              className="font-mono"
              autoComplete="off"
            />
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="flex flex-col gap-2">
              <Label htmlFor="storage-region">Region</Label>
              <Input
                id="storage-region"
                name="region"
                defaultValue={storage?.region}
                placeholder="us-east-1"
                className="font-mono"
                autoComplete="off"
              />
            </div>
            <label
              htmlFor="storage-path-style"
              className="flex items-center gap-2.5 self-end rounded-md border p-2.5 text-sm"
            >
              <input
                id="storage-path-style"
                name="forcePathStyle"
                type="checkbox"
                defaultChecked={storage?.forcePathStyle ?? true}
                className="accent-brand"
              />
              Path-style addressing
            </label>
          </div>

          <fieldset className="flex flex-col gap-4 rounded-md border p-3">
            <legend className="px-1 font-medium text-sm">Credentials</legend>
            <p className="text-muted-foreground text-xs">
              {editing
                ? `Sealed under this deployment's master key and never shown again — currently ${storage.accessKeyIdHint}. Leave both fields empty to keep them.`
                : 'Sealed under this deployment’s master key on the way in. The console cannot read them back.'}
            </p>
            <div className="flex flex-col gap-2">
              <Label htmlFor="storage-access-key">Access key ID</Label>
              <Input
                id="storage-access-key"
                name="accessKeyId"
                required={!editing}
                className="font-mono"
                autoComplete="off"
              />
            </div>
            <div className="flex flex-col gap-2">
              <Label htmlFor="storage-secret-key">Secret access key</Label>
              <Input
                id="storage-secret-key"
                name="secretAccessKey"
                type="password"
                required={!editing}
                className="font-mono"
                autoComplete="new-password"
              />
            </div>
          </fieldset>

          <FormMessage error={state.error} />

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <SubmitButton variant="brand" pendingLabel="Saving…">
              {editing ? 'Save changes' : 'Register'}
            </SubmitButton>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
