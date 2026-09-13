'use server';

import { revalidatePath } from 'next/cache';
import { redirect } from 'next/navigation';
import { api } from '../../lib/api';
import { type FormState, failed, succeeded } from '../../lib/form';
import type { Bucket, BucketMode } from '../../lib/types';

export async function createBucketAction(previous: FormState, formData: FormData): Promise<FormState> {
  const mode = String(formData.get('mode') ?? 'internal') as BucketMode;
  const backStorageId = String(formData.get('backStorageId') ?? '').trim();
  const backendBucket = String(formData.get('backendBucket') ?? '').trim();

  try {
    await api<Bucket>('/buckets', {
      method: 'POST',
      body: {
        name: String(formData.get('name') ?? '').trim(),
        mode,
        // The control plane rejects a backend on an internal bucket rather than
        // ignoring it, so the fields are omitted and not blanked.
        ...(mode === 'internal' ? {} : { backStorageId, backendBucket }),
      },
    });
  } catch (error) {
    return failed(previous, error, 'The bucket could not be created.');
  }

  revalidatePath('/buckets');
  revalidatePath('/');
  return succeeded(previous);
}

export async function deleteBucketAction(previous: FormState, formData: FormData): Promise<FormState> {
  const id = String(formData.get('bucketId') ?? '');

  try {
    await api<void>(`/buckets/${id}`, { method: 'DELETE' });
  } catch (error) {
    return failed(previous, error, 'The bucket could not be deleted.');
  }

  revalidatePath('/buckets');
  revalidatePath('/');
  if (formData.get('returnToList')) redirect('/buckets');
  return succeeded(previous);
}
