import type { Metadata } from 'next';
import { ActivateForm } from '../../../components/auth/activate-form';

export const metadata: Metadata = { title: 'Redeem a token' };

export default async function ActivatePage({ searchParams }: { searchParams: Promise<{ email?: string }> }) {
  const { email } = await searchParams;

  return <ActivateForm email={email} />;
}
