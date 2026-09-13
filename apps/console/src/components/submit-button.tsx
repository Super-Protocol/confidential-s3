'use client';

import { Button } from '@confidential-router/ui/components/button';
import type * as React from 'react';
import { useFormStatus } from 'react-dom';

export interface SubmitButtonProps extends React.ComponentProps<typeof Button> {
  /** Replaces the label while the action is in flight. */
  pendingLabel?: string;
}

/**
 * A submit button that disables itself and says so while its form's action runs.
 *
 * `useFormStatus` reads the state of the enclosing form, so this works for every form in
 * the console without any of them holding a `pending` flag of their own — and it keeps
 * a double-click from creating two buckets.
 */
export function SubmitButton({ children, pendingLabel, disabled, ...props }: SubmitButtonProps) {
  const { pending } = useFormStatus();

  return (
    <Button type="submit" disabled={pending || disabled} {...props}>
      {pending && pendingLabel ? pendingLabel : children}
    </Button>
  );
}
