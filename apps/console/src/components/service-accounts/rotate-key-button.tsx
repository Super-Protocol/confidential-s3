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
import { RefreshCw } from 'lucide-react';
import * as React from 'react';
import { IDLE } from '../../lib/form';
import type { Credentials } from '../../lib/types';
import { FormMessage } from '../form-message';
import { SubmitButton } from '../submit-button';
import { rotateKeyAction } from './actions';
import { CredentialsPanel } from './credentials-panel';

export interface RotateKeyButtonProps {
  accountId: string;
  accountName: string;
  trigger?: React.ReactNode;
}

export function RotateKeyButton({ accountId, accountName, trigger }: RotateKeyButtonProps) {
  const [open, setOpen] = React.useState(false);
  const [issued, setIssued] = React.useState<Credentials | null>(null);
  const [state, action] = React.useActionState(rotateKeyAction, IDLE);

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
          {trigger ?? (
            <Button variant="outline">
              <RefreshCw aria-hidden="true" /> Rotate key
            </Button>
          )}
        </DialogTrigger>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Rotate the key for {accountName}?</DialogTitle>
            <DialogDescription>
              The current secret stops working immediately — there is no overlap window, because the secret is derived
              from a salt this replaces. Every client using this key has to be updated together.
            </DialogDescription>
          </DialogHeader>
          <form action={action} className="flex flex-col gap-4">
            <input type="hidden" name="accountId" value={accountId} />
            <FormMessage error={state.error} />
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setOpen(false)}>
                Cancel
              </Button>
              <SubmitButton variant="destructive" pendingLabel="Rotating…">
                Rotate now
              </SubmitButton>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <CredentialsPanel credentials={issued} onClose={() => setIssued(null)} />
    </>
  );
}
