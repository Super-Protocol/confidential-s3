import { Overview } from '../../components/overview';
import { PageHeader } from '../../components/page-header';
import { api, requireSession } from '../../lib/api';
import { publicS3Endpoint } from '../../lib/deployment';
import type { BackStorage, Bucket, ServiceAccount } from '../../lib/types';

export default async function OverviewPage() {
  const session = await requireSession();
  const [buckets, accounts, storages] = await Promise.all([
    api<Bucket[]>('/buckets', {}, session),
    api<ServiceAccount[]>('/service-accounts', {}, session),
    api<BackStorage[]>('/back-storages', {}, session),
  ]);

  return (
    <>
      <PageHeader
        title="Overview"
        description="S3-compatible object storage running inside a confidential environment."
      />
      <Overview buckets={buckets} accounts={accounts} storageCount={storages.length} s3Endpoint={publicS3Endpoint()} />
    </>
  );
}
