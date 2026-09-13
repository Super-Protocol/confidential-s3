'use client';

import { Card, CardContent, CardDescription, CardHeader } from '@confidential-router/ui/components/card';
import { Input } from '@confidential-router/ui/components/input';
import { Label } from '@confidential-router/ui/components/label';
import Link from 'next/link';
import { useActionState } from 'react';
import { IDLE } from '../../lib/form';
import { FormMessage } from '../form-message';
import { SubmitButton } from '../submit-button';
import { activateAction } from './actions';

/** The control plane's own minimum, repeated here so the rule is visible before it fails. */
const MIN_PASSWORD_LENGTH = 12;

export interface ActivateFormProps {
  /** Pre-filled from an invite link, when there is one. */
  email?: string;
}

/**
 * First sign-in. The deployment's admin arrives with the bootstrap token that the
 * marketplace showed as a `type: secret` output; everyone else arrives with an invite
 * token an admin gave them. Same form, same endpoint.
 */
export function ActivateForm({ email }: ActivateFormProps) {
  const [state, action] = useActionState(activateAction, IDLE);

  return (
    <Card>
      <CardHeader>
        <h1 className="font-semibold leading-none">Redeem your token</h1>
        <CardDescription>
          One-time use. Choose a password now — there is no mailer on this deployment, so an admin has to issue a new
          token if you lose it.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form action={action} className="flex flex-col gap-4">
          <div className="flex flex-col gap-2">
            <Label htmlFor="email">Email</Label>
            <Input
              id="email"
              name="email"
              type="email"
              autoComplete="username"
              required
              defaultValue={email}
              placeholder="you@example.com"
            />
          </div>
          <div className="flex flex-col gap-2">
            <Label htmlFor="token">Token</Label>
            <Input id="token" name="token" required autoComplete="one-time-code" className="font-mono" />
          </div>
          <div className="flex flex-col gap-2">
            <Label htmlFor="password">New password</Label>
            <Input
              id="password"
              name="password"
              type="password"
              autoComplete="new-password"
              required
              minLength={MIN_PASSWORD_LENGTH}
            />
            <p className="text-muted-foreground text-xs">At least {MIN_PASSWORD_LENGTH} characters.</p>
          </div>
          <div className="flex flex-col gap-2">
            <Label htmlFor="confirmPassword">Repeat password</Label>
            <Input
              id="confirmPassword"
              name="confirmPassword"
              type="password"
              autoComplete="new-password"
              required
              minLength={MIN_PASSWORD_LENGTH}
              aria-describedby={state.error ? 'activate-error' : undefined}
              aria-invalid={state.error !== null || undefined}
            />
          </div>

          <FormMessage error={state.error} id="activate-error" />

          <SubmitButton variant="brand" className="w-full" pendingLabel="Redeeming…">
            Redeem and sign in
          </SubmitButton>
        </form>
      </CardContent>
      <CardContent className="pt-0">
        <p className="text-center text-muted-foreground text-sm">
          Already have a password?{' '}
          <Link href="/login" className="font-medium text-brand-emphasis underline-offset-4 hover:underline">
            Sign in
          </Link>
        </p>
      </CardContent>
    </Card>
  );
}
