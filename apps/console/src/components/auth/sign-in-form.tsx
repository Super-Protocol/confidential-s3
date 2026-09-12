'use client';

import { Card, CardContent, CardDescription, CardHeader } from '@confidential-router/ui/components/card';
import { Input } from '@confidential-router/ui/components/input';
import { Label } from '@confidential-router/ui/components/label';
import Link from 'next/link';
import { useActionState } from 'react';
import { IDLE } from '../../lib/form';
import { FormMessage } from '../form-message';
import { SubmitButton } from '../submit-button';
import { signInAction } from './actions';

export function SignInForm() {
  const [state, action] = useActionState(signInAction, IDLE);

  return (
    <Card>
      <CardHeader>
        <h1 className="font-semibold leading-none">Sign in</h1>
        <CardDescription>
          Console access is per workspace member. Machine clients use an access key instead.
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
              placeholder="you@example.com"
              aria-describedby={state.error ? 'sign-in-error' : undefined}
              aria-invalid={state.error !== null || undefined}
            />
          </div>
          <div className="flex flex-col gap-2">
            <Label htmlFor="password">Password</Label>
            <Input id="password" name="password" type="password" autoComplete="current-password" required />
          </div>

          <FormMessage error={state.error} id="sign-in-error" />

          <SubmitButton variant="brand" className="w-full" pendingLabel="Signing in…">
            Sign in
          </SubmitButton>
        </form>
      </CardContent>
      <CardContent className="pt-0">
        {/* The only way into a fresh deployment, so it is never hidden behind a
            "forgot your password" flow that has no mailer to run it. */}
        <p className="text-center text-muted-foreground text-sm">
          First sign-in, or an invite?{' '}
          <Link href="/activate" className="font-medium text-brand-emphasis underline-offset-4 hover:underline">
            Redeem a token
          </Link>
        </p>
      </CardContent>
    </Card>
  );
}
