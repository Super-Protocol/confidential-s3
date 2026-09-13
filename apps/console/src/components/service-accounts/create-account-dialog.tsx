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
import { IDLE } from '../../lib/form';
import type { Credentials } from '../../lib/types';
import { FormMessage } from '../form-message';
import { SubmitButton } from '../submit-button';
import { createAccountAction } from './actions';
import { CredentialsPanel } from './credentials-panel';

/** Create an access key, then show the credential once and only once. */
export function CreateAccountDialog() {
  const [open, setOpen] = React.useState(false);
  const [issued, setIssued] = React.useState<Credentials | null>(null);
  const [state, action] = React.useActionState(createAccountAction, IDLE);

  React.useEffect(() => {
    if (state.status === 'ok') {
      setOpen(false);
      setIssued(state.payload as Credentials);
    }
  }, [state]);

  return (
    <>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogTrigger asChild>
          <Button variant="brand">
            <Plus aria-hidden="true" /> New access key
          </Button>
        </DialogTrigger>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>New access key</DialogTitle>
            <DialogDescription>
              A service account with an access key and secret key, for any S3 client. It reaches nothing until you grant
              it a bucket.
            </DialogDescription>
          </DialogHeader>
          <form action={action} className="flex flex-col gap-4">
            <div className="flex flex-col gap-2">
              <Label htmlFor="account-name">Name</Label>
              <Input id="account-name" name="name" required autoComplete="off" placeholder="backup-agent" />
            </div>
            <div className="flex flex-col gap-2">
              <Label htmlFor="account-description">Description</Label>
              <Input
                id="account-description"
                name="description"
                autoComplete="off"
                placeholder="What uses this key (optional)"
              />
            </div>
            <FormMessage error={state.error} />
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setOpen(false)}>
                Cancel
              </Button>
              <SubmitButton variant="brand" pendingLabel="Creating…">
                Create
              </SubmitButton>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <CredentialsPanel credentials={issued} onClose={() => setIssued(null)} />
    </>
  );
}
