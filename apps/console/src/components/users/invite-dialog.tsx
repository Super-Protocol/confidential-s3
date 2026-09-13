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
import { UserPlus } from 'lucide-react';
import * as React from 'react';
import { IDLE } from '../../lib/form';
import type { Invite } from '../../lib/types';
import { FormMessage } from '../form-message';
import { SubmitButton } from '../submit-button';
import { inviteUserAction } from './actions';
import { InvitePanel } from './invite-panel';

export function InviteDialog() {
  const [open, setOpen] = React.useState(false);
  const [invite, setInvite] = React.useState<Invite | null>(null);
  const [state, action] = React.useActionState(inviteUserAction, IDLE);

  React.useEffect(() => {
    if (state.status === 'ok') {
      setOpen(false);
      setInvite(state.payload as Invite);
    }
  }, [state]);

  return (
    <>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogTrigger asChild>
          <Button variant="brand">
            <UserPlus aria-hidden="true" /> Invite member
          </Button>
        </DialogTrigger>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Invite a member</DialogTitle>
            <DialogDescription>
              An admin manages the workspace — members, backends and everything under it. A user creates buckets and
              keys, and cannot see the roster.
            </DialogDescription>
          </DialogHeader>
          <form action={action} className="flex flex-col gap-4">
            <div className="flex flex-col gap-2">
              <Label htmlFor="invite-email">Email</Label>
              <Input id="invite-email" name="email" type="email" required autoComplete="off" />
            </div>
            <fieldset className="flex flex-col gap-2">
              <legend className="mb-1 font-medium text-sm">Role</legend>
              <div className="flex gap-2">
                {(['user', 'admin'] as const).map((role) => (
                  <label
                    key={role}
                    htmlFor={`invite-role-${role}`}
                    className="flex flex-1 cursor-pointer items-center gap-2 rounded-md border p-3 text-sm capitalize has-checked:border-brand-border has-checked:bg-brand-muted/40"
                  >
                    <input
                      id={`invite-role-${role}`}
                      type="radio"
                      name="role"
                      value={role}
                      defaultChecked={role === 'user'}
                      className="accent-brand"
                    />
                    {role}
                  </label>
                ))}
              </div>
            </fieldset>
            <FormMessage error={state.error} />
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setOpen(false)}>
                Cancel
              </Button>
              <SubmitButton variant="brand" pendingLabel="Inviting…">
                Invite
              </SubmitButton>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <InvitePanel invite={invite} onClose={() => setInvite(null)} />
    </>
  );
}
