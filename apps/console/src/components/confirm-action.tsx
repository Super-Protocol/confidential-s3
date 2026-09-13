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
import type * as React from 'react';
import { useActionState, useEffect, useState } from 'react';
import { toast } from 'sonner';
import { type FormState, IDLE } from '../lib/form';
import { FormMessage } from './form-message';
import { SubmitButton } from './submit-button';

export interface ConfirmActionProps {
  action: (state: FormState, formData: FormData) => Promise<FormState>;
  /** Hidden inputs the action reads — the id of whatever is being acted on. */
  fields: Record<string, string>;
  trigger: React.ReactNode;
  title: string;
  description: React.ReactNode;
  confirmLabel: string;
  pendingLabel?: string;
  successMessage: string;
  destructive?: boolean;
}

/**
 * One confirmation dialog for every irreversible action in the console.
 *
 * The dialog stays open when the action fails so the reason is readable next to the
 * button that produced it — deleting a bucket that still holds encrypted objects is
 * refused with an explanation, and a toast that vanishes is the wrong place for it.
 */
export function ConfirmAction({
  action,
  fields,
  trigger,
  title,
  description,
  confirmLabel,
  pendingLabel,
  successMessage,
  destructive = true,
}: ConfirmActionProps) {
  const [open, setOpen] = useState(false);
  const [state, submit] = useActionState(action, IDLE);

  useEffect(() => {
    if (state.status === 'ok') {
      setOpen(false);
      toast.success(successMessage);
    }
  }, [state, successMessage]);

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>{trigger}</DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <form action={submit} className="flex flex-col gap-4">
          {Object.entries(fields).map(([name, value]) => (
            <input key={name} type="hidden" name={name} value={value} />
          ))}
          <FormMessage error={state.error} />
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <SubmitButton variant={destructive ? 'destructive' : 'default'} pendingLabel={pendingLabel}>
              {confirmLabel}
            </SubmitButton>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
