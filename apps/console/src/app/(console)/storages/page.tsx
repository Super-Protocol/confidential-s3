import type { Metadata } from 'next';
import { PageHeader } from '../../../components/page-header';
import { StorageDialog } from '../../../components/storages/storage-dialog';
import { StorageTable } from '../../../components/storages/storage-table';
import { api, requireSession } from '../../../lib/api';
import type { BackStorage } from '../../../lib/types';

export const metadata: Metadata = { title: 'Back storages' };

export default async function StoragesPage() {
  const session = await requireSession();
  const storages = await api<BackStorage[]>('/back-storages', {}, session);
  const canManage = session.user.role === 'admin';

  return (
    <>
      <PageHeader
        title="Back storages"
        description="External S3 endpoints this workspace may place buckets on. Credentials are sealed on entry and are readable only by the data plane."
        action={canManage ? <StorageDialog /> : undefined}
      />
      <StorageTable storages={storages} canManage={canManage} />
    </>
  );
}
