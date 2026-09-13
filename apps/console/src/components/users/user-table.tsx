'use client';

import { Badge } from '@confidential-router/ui/components/badge';
import { Button } from '@confidential-router/ui/components/button';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@confidential-router/ui/components/table';
import { KeyRound, Trash2 } from 'lucide-react';
import * as React from 'react';
import { toast } from 'sonner';
import { IDLE } from '../../lib/form';
import { formatDate } from '../../lib/format';
import type { Invite, User, UserStatus } from '../../lib/types';
import { ConfirmAction } from '../confirm-action';
import { SubmitButton } from '../submit-button';
import { reinviteUserAction, removeUserAction, updateUserAction } from './actions';
import { InvitePanel } from './invite-panel';

const STATUS_TONE: Record<UserStatus, 'success' | 'warning' | 'outline'> = {
  active: 'success',
  invited: 'outline',
  disabled: 'warning',
};

export interface UserTableProps {
  users: User[];
  /** The signed-in admin: their own row offers no way to lock themselves out. */
  currentUserId: string;
}

export function UserTable({ users, currentUserId }: UserTableProps) {
  const [invite, setInvite] = React.useState<Invite | null>(null);

  return (
    <>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Email</TableHead>
            <TableHead>Role</TableHead>
            <TableHead>Status</TableHead>
            <TableHead>Added</TableHead>
            <TableHead className="w-0" />
          </TableRow>
        </TableHeader>
        <TableBody>
          {users.map((user) => {
            const self = user.id === currentUserId;
            return (
              <TableRow key={user.id}>
                <TableCell className="font-medium">
                  {user.email}
                  {self ? <span className="ml-2 text-muted-foreground text-xs">(you)</span> : null}
                </TableCell>
                <TableCell>
                  <RoleSwitch user={user} disabled={self} />
                </TableCell>
                <TableCell>
                  <Badge variant={STATUS_TONE[user.status]}>{user.status}</Badge>
                </TableCell>
                <TableCell className="text-muted-foreground text-sm">{formatDate(user.createdAt)}</TableCell>
                <TableCell>
                  <div className="flex items-center justify-end gap-1">
                    <ReinviteButton user={user} onIssued={setInvite} />
                    {self ? null : (
                      <ConfirmAction
                        action={removeUserAction}
                        fields={{ userId: user.id }}
                        title={`Remove ${user.email}?`}
                        description="Their console access ends. Buckets and access keys they created stay — they belong to the workspace, not to them."
                        confirmLabel="Remove"
                        pendingLabel="Removing…"
                        successMessage={`${user.email} removed.`}
                        trigger={
                          <Button variant="ghost" size="icon" aria-label={`Remove ${user.email}`}>
                            <Trash2 className="size-4" aria-hidden="true" />
                          </Button>
                        }
                      />
                    )}
                  </div>
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>

      <InvitePanel invite={invite} onClose={() => setInvite(null)} />
    </>
  );
}

/**
 * Role as a two-state form rather than a menu: there are exactly two roles, and the
 * change is one submission either way.
 */
function RoleSwitch({ user, disabled }: { user: User; disabled: boolean }) {
  const [state, submit] = React.useActionState(updateUserAction, IDLE);
  const next = user.role === 'admin' ? 'user' : 'admin';

  React.useEffect(() => {
    if (state.status === 'ok') toast.success(`${user.email} is now a ${next === 'admin' ? 'user' : 'admin'}.`);
    if (state.status === 'error' && state.error) toast.error(state.error);
  }, [state, user.email, next]);

  if (disabled) {
    // An admin demoting themselves is how a workspace ends up with no admin at all.
    return <Badge variant="secondary">{user.role}</Badge>;
  }

  return (
    <form action={submit} className="flex items-center gap-2">
      <input type="hidden" name="userId" value={user.id} />
      <input type="hidden" name="role" value={next} />
      <Badge variant="secondary">{user.role}</Badge>
      <SubmitButton variant="ghost" size="sm" pendingLabel="…">
        Make {next}
      </SubmitButton>
    </form>
  );
}

function ReinviteButton({ user, onIssued }: { user: User; onIssued: (invite: Invite) => void }) {
  const [state, submit] = React.useActionState(reinviteUserAction, IDLE);

  React.useEffect(() => {
    if (state.status === 'ok') onIssued(state.payload as Invite);
    if (state.status === 'error' && state.error) toast.error(state.error);
  }, [state, onIssued]);

  return (
    <form action={submit}>
      <input type="hidden" name="userId" value={user.id} />
      {/* One button for "resend the invite" and "reset the password": both arm a fresh
          one-time token, which is the only credential-recovery path without a mailer. */}
      <SubmitButton
        variant="ghost"
        size="icon"
        aria-label={
          user.status === 'invited' ? `Reissue the invite for ${user.email}` : `Reset ${user.email}'s password`
        }
      >
        <KeyRound className="size-4" aria-hidden="true" />
      </SubmitButton>
    </form>
  );
}
