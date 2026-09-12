'use server';

import { redirect } from 'next/navigation';
import { apiPublic } from '../../lib/api';
import { type FormState, failed } from '../../lib/form';
import { clearSession, writeSession } from '../../lib/session';
import type { Session } from '../../lib/types';

/**
 * Sign in with an email and password.
 *
 * The redirect is outside the try: `redirect()` works by throwing, so catching around it
 * would turn a successful sign-in into "Sign-in failed".
 */
export async function signInAction(previous: FormState, formData: FormData): Promise<FormState> {
  const email = String(formData.get('email') ?? '');
  const password = String(formData.get('password') ?? '');

  try {
    const session = await apiPublic<Session>('/auth/login', { email, password });
    await writeSession(session);
  } catch (error) {
    return failed(previous, error, 'Sign-in failed.');
  }

  redirect('/');
}

/**
 * First sign-in: redeem the deployment's bootstrap token, or an invite token, and choose
 * a password (ADR-001 §7). One form for both because they are one flow — the only
 * difference is who armed the token.
 */
export async function activateAction(previous: FormState, formData: FormData): Promise<FormState> {
  const email = String(formData.get('email') ?? '');
  const token = String(formData.get('token') ?? '').trim();
  const password = String(formData.get('password') ?? '');
  const confirmation = String(formData.get('confirmPassword') ?? '');

  if (password !== confirmation) {
    return failed(previous, null, 'The two passwords do not match.');
  }

  try {
    const session = await apiPublic<Session>('/auth/redeem', { email, token, password });
    await writeSession(session);
  } catch (error) {
    return failed(previous, error, 'The token could not be redeemed.');
  }

  redirect('/');
}

export async function signOutAction(): Promise<void> {
  await clearSession();
  redirect('/login');
}
