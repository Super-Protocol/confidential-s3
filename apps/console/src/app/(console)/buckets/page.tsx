import type { Metadata } from 'next';
import { BucketTable } from '../../../components/buckets/bucket-table';
import { CreateBucketDialog } from '../../../components/buckets/create-bucket-dialog';
import { PageHeader } from '../../../components/page-header';
import { api } from '../../../lib/api';
import type { BackStorage, Bucket } from '../../../lib/types';

export const metadata: Metadata = { title: 'Buckets' };

export default async function BucketsPage() {
  // Both lists come from the control plane on every render; the create form needs the
  // backends to offer, and the table needs them to name a bucket's backend.
  const [buckets, storages] = await Promise.all([api<Bucket[]>('/buckets'), api<BackStorage[]>('/back-storages')]);

  return (
    <>
      <PageHeader
        title="Buckets"
        description="Every bucket is plain S3 to a client. The mode decides where its bytes actually live."
        action={<CreateBucketDialog storages={storages} />}
      />
      <BucketTable buckets={buckets} storages={storages} />
    </>
  );
}
