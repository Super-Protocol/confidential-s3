import { Badge } from '@confidential-router/ui/components/badge';
import { ErrorState } from '@confidential-router/ui/components/error-state';
import { GATEWAY_SYNC_PENDING } from '@confidential-s3/contracts';
import type { Metadata } from 'next';
import { notFound } from 'next/navigation';
import { BucketModeBadge } from '../../../../components/buckets/bucket-modes';
import { ObjectLockCard } from '../../../../components/buckets/object-lock-card';
import { ObjectBrowser } from '../../../../components/objects/object-browser';
import { ProvisioningState } from '../../../../components/objects/provisioning-state';
import { PageHeader } from '../../../../components/page-header';
import { ApiError, api, requireSession } from '../../../../lib/api';
import { normalizePrefix } from '../../../../lib/object-paths';
import type { Bucket, ObjectListing } from '../../../../lib/types';

type PageProps = {
  params: Promise<{ bucketId: string }>;
  searchParams: Promise<{ prefix?: string; token?: string }>;
};

export async function generateMetadata({ params }: PageProps): Promise<Metadata> {
  const { bucketId } = await params;
  try {
    const bucket = await api<Bucket>(`/buckets/${bucketId}`);
    return { title: bucket.name };
  } catch {
    return { title: 'Bucket' };
  }
}

export default async function BucketPage({ params, searchParams }: PageProps) {
  const { bucketId } = await params;
  const { prefix, token } = await searchParams;
  const session = await requireSession();

  let bucket: Bucket;
  try {
    bucket = await api<Bucket>(`/buckets/${bucketId}`);
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) notFound();
    throw error;
  }

  const query = new URLSearchParams({ prefix: normalizePrefix(prefix) });
  if (token) query.set('continuationToken', token);

  // The listing is the one part of this screen that depends on the data plane being
  // reachable. When it is not, the bucket's own details still render and the failure is
  // stated where the files would have been, rather than replacing the whole page.
  //
  // One of those failures is not a failure: a bucket the control plane has created and
  // the gateway has not synced yet. The control plane marks that window (SUP-1010) and
  // it gets a screen of its own, because quoting the data plane's `AccessDenied` sends
  // the reader after a permission problem that is not there.
  let listing: ObjectListing | null = null;
  let listingError: string | null = null;
  let provisioning = false;
  try {
    listing = await api<ObjectListing>(`/buckets/${bucketId}/objects?${query}`);
  } catch (error) {
    if (error instanceof ApiError && error.reason === GATEWAY_SYNC_PENDING) {
      provisioning = true;
    } else {
      listingError = error instanceof ApiError ? error.message : 'The object listing could not be loaded.';
    }
  }

  return (
    <>
      <PageHeader
        title={bucket.name}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <BucketModeBadge mode={bucket.mode} />
            {bucket.objectLockEnabled ? <Badge variant="success">Object Lock</Badge> : null}
            {bucket.mode === 'internal' ? (
              <span>Served by the built-in engine, inside the confidential environment.</span>
            ) : (
              <span>
                Backed by <span className="font-mono">{bucket.backendBucket}</span> on a registered storage.
              </span>
            )}
          </span>
        }
      />

      {/* Only where there is something to say: a bucket without locking gets one
          sentence about why it cannot have it, and only on its own page. */}
      {bucket.objectLockEnabled ? <ObjectLockCard bucket={bucket} /> : null}

      {listing ? (
        <ObjectBrowser bucket={bucket} listing={listing} role={session.user.role} />
      ) : provisioning ? (
        <ProvisioningState bucketName={bucket.name} />
      ) : (
        <ErrorState title="The objects could not be listed" description={listingError} />
      )}
    </>
  );
}
