'use client';

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@confidential-router/ui/components/card';
import { Input } from '@confidential-router/ui/components/input';
import { Label } from '@confidential-router/ui/components/label';
import * as React from 'react';
import { toast } from 'sonner';
import { IDLE } from '../../lib/form';
import { FormMessage } from '../form-message';
import { SubmitButton } from '../submit-button';
import { changePasswordAction } from './actions';

/** The control plane's own minimum, repeated so the rule is visible before it fails. */
const MIN_PASSWORD_LENGTH = 12;

export function PasswordCard() {
  const [state, action] = React.useActionState(changePasswordAction, IDLE);
  const form = React.useRef<HTMLFormElement>(null);

  React.useEffect(() => {
    if (state.status === 'ok') {
      toast.success('Password changed.');
      form.current?.reset();
    }
  }, [state]);

  return (
    <Card>
      <CardHeader>
        <CardTitle>Password</CardTitle>
        <CardDescription>
          Sessions already open keep working — the token is stateless and carries no password state.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form ref={form} action={action} className="flex max-w-sm flex-col gap-4">
          <div className="flex flex-col gap-2">
            <Label htmlFor="currentPassword">Current password</Label>
            <Input
              id="currentPassword"
              name="currentPassword"
              type="password"
              required
              autoComplete="current-password"
            />
          </div>
          <div className="flex flex-col gap-2">
            <Label htmlFor="newPassword">New password</Label>
            <Input
              id="newPassword"
              name="newPassword"
              type="password"
              required
              minLength={MIN_PASSWORD_LENGTH}
              autoComplete="new-password"
            />
          </div>
          <div className="flex flex-col gap-2">
            <Label htmlFor="confirmPassword">Repeat new password</Label>
            <Input
              id="confirmPassword"
              name="confirmPassword"
              type="password"
              required
              minLength={MIN_PASSWORD_LENGTH}
              autoComplete="new-password"
            />
          </div>
          <FormMessage error={state.error} />
          <div>
            <SubmitButton pendingLabel="Changing…">Change password</SubmitButton>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
