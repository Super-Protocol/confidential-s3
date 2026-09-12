import type { Metadata } from 'next';
import { redirect } from 'next/navigation';
import { SignInForm } from '../../../components/auth/sign-in-form';
import { readSession } from '../../../lib/session';

export const metadata: Metadata = { title: 'Sign in' };

export default async function LoginPage() {
  // Someone who is already signed in wants the console, not another sign-in form.
  if (await readSession()) redirect('/');

  return <SignInForm />;
}
