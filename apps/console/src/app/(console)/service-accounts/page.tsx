import type { Metadata } from 'next';
import { PageHeader } from '../../../components/page-header';
import { AccountTable } from '../../../components/service-accounts/account-table';
import { CreateAccountDialog } from '../../../components/service-accounts/create-account-dialog';
import { api } from '../../../lib/api';
import type { ServiceAccount } from '../../../lib/types';

export const metadata: Metadata = { title: 'Access keys' };

export default async function ServiceAccountsPage() {
  const accounts = await api<ServiceAccount[]>('/service-accounts');

  return (
    <>
      <PageHeader
        title="Access keys"
        description="Service accounts for machine clients. Each holds one access key / secret key pair and reaches only the buckets it has been granted."
        action={<CreateAccountDialog />}
      />
      <AccountTable accounts={accounts} />
    </>
  );
}
