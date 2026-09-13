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
import { TriangleAlert } from 'lucide-react';
import type { Credentials } from '../../lib/types';

export interface CredentialsPanelProps {
  credentials: Credentials | null;
  onClose: () => void;
}

/**
 * The display-once credential.
 *
 * Only the salt is kept, so the secret shown here exists nowhere else the moment this
 * dialog closes — there is no endpoint that could show it again and no "reveal" to come
 * back to. The dialog therefore says so plainly, offers the pair as text to copy, and
 * makes closing it a deliberate act rather than a click outside.
 */
export function CredentialsPanel({ credentials, onClose }: CredentialsPanelProps) {
  if (!credentials) return null;

  const asEnv = [`AWS_ACCESS_KEY_ID=${credentials.accessKey}`, `AWS_SECRET_ACCESS_KEY=${credentials.secretKey}`].join(
    '\n',
  );

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-xl" showCloseButton={false}>
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <span className="flex size-8 items-center justify-center rounded-full bg-warning/15 text-warning">
              <TriangleAlert className="size-4" aria-hidden="true" />
            </span>
            Copy the secret key now
          </DialogTitle>
          <DialogDescription>
            This deployment stores only a salt, not the secret. Closing this dialog is the last time it exists — if it
            is lost, rotate the key and update the client.
          </DialogDescription>
        </DialogHeader>

        <dl className="flex flex-col gap-3">
          <div className="flex flex-col gap-1">
            <dt className="font-medium text-muted-foreground text-xs uppercase tracking-wide">Access key ID</dt>
            <dd className="flex items-start gap-2">
              <code
                data-testid="access-key"
                className="min-w-0 flex-1 break-all rounded-md bg-muted px-3 py-2 font-mono text-xs"
              >
                {credentials.accessKey}
              </code>
              <CopyButton value={credentials.accessKey} label="Copy the access key ID" />
            </dd>
          </div>
          <div className="flex flex-col gap-1">
            <dt className="font-medium text-muted-foreground text-xs uppercase tracking-wide">Secret access key</dt>
            <dd className="flex items-start gap-2">
              <code
                data-testid="secret-key"
                className="min-w-0 flex-1 break-all rounded-md bg-muted px-3 py-2 font-mono text-xs"
              >
                {credentials.secretKey}
              </code>
              <CopyButton value={credentials.secretKey} label="Copy the secret access key" />
            </dd>
          </div>
        </dl>

        <DialogFooter className="sm:justify-between">
          <CopyButton value={asEnv} label="Copy both as environment variables" variant="outline" showLabel />
          <Button variant="brand" onClick={onClose}>
            I have copied it
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
