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
import { FolderPlus } from 'lucide-react';
import * as React from 'react';
import { toast } from 'sonner';
import { IDLE } from '../../lib/form';
import { FormMessage } from '../form-message';
import { SubmitButton } from '../submit-button';
import { createFolderAction } from './actions';

export function NewFolderDialog({ bucketId, prefix }: { bucketId: string; prefix: string }) {
  const [open, setOpen] = React.useState(false);
  const [state, action] = React.useActionState(createFolderAction, IDLE);

  React.useEffect(() => {
    if (state.status === 'ok') {
      setOpen(false);
      toast.success('Folder created.');
    }
  }, [state]);

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button variant="outline">
          <FolderPlus aria-hidden="true" /> New folder
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>New folder</DialogTitle>
          <DialogDescription>
            S3 has no folders. This writes an empty marker object so the name shows up in the listing; it disappears
            again if everything under it is deleted.
          </DialogDescription>
        </DialogHeader>
        <form action={action} className="flex flex-col gap-4">
          <input type="hidden" name="bucketId" value={bucketId} />
          <input type="hidden" name="prefix" value={prefix} />
          <div className="flex flex-col gap-2">
            <Label htmlFor="folder-name">Name</Label>
            <Input id="folder-name" name="name" required autoComplete="off" className="font-mono" />
          </div>
          <FormMessage error={state.error} />
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <SubmitButton variant="brand" pendingLabel="Creating…">
              Create folder
            </SubmitButton>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
