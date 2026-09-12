'use client';

import { Button } from '@confidential-router/ui/components/button';
import { CopyButton } from '@confidential-router/ui/components/copy-button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@confidential-router/ui/components/dialog';
import { formatDate } from '../../lib/format';
import type { Invite } from '../../lib/types';

/**
 * The invite token, shown once.
 *
 * Only its hash is stored, and this deployment has no mailer — so the admin who created
 * the invite is the delivery mechanism, and the dialog gives them a link that already
 * carries the address alongside the raw token.
 */
export function InvitePanel({ invite, onClose }: { invite: Invite | null; onClose: () => void }) {
  if (!invite) return null;

  const link = `/activate?email=${encodeURIComponent(invite.user.email)}`;

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent showCloseButton={false}>
        <DialogHeader>
          <DialogTitle>Invite for {invite.user.email}</DialogTitle>
          <DialogDescription>
            Valid until {formatDate(invite.expiresAt)}, once. There is no mailer here — pass this on yourself, over a
            channel you trust.
          </DialogDescription>
        </DialogHeader>

        <div className="flex flex-col gap-3">
          <div className="flex items-start gap-2">
            <code
              data-testid="invite-token"
              className="min-w-0 flex-1 break-all rounded-md bg-muted px-3 py-2 font-mono text-xs"
            >
              {invite.inviteToken}
            </code>
            <CopyButton value={invite.inviteToken} label="Copy the invite token" />
          </div>
          <p className="text-muted-foreground text-sm">
            They redeem it at <span className="font-mono">{link}</span> and choose a password there.
          </p>
        </div>

        <DialogFooter>
          <Button variant="brand" onClick={onClose}>
            Done
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
