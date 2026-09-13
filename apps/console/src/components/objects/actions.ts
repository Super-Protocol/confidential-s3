'use server';

import { revalidatePath } from 'next/cache';
import { ApiError, api, apiRaw, requireSession } from '../../lib/api';
import { type FormState, failed, succeeded } from '../../lib/form';
import { keyForUpload, normalizePrefix } from '../../lib/object-paths';
import type { DeleteResult } from '../../lib/types';

export async function deleteObjectsAction(previous: FormState, formData: FormData): Promise<FormState> {
  const bucketId = String(formData.get('bucketId') ?? '');
  const keys = formData.getAll('key').map(String).filter(Boolean);

  if (keys.length === 0) {
    return failed(previous, null, 'Nothing was selected to delete.');
  }

  try {
    const result = await api<DeleteResult>(`/buckets/${bucketId}/objects/delete`, {
      method: 'POST',
      body: { keys },
    });
    // `DeleteObjects` reports per-key failures in its body instead of failing, so a
    // response that looks successful can still have deleted nothing.
    if (result.errors.length > 0) {
      const [first] = result.errors;
      return failed(previous, null, `${first.key}: ${first.message}`);
    }
  } catch (error) {
    return failed(previous, error, 'The objects could not be deleted.');
  }

  revalidatePath(`/buckets/${bucketId}`);
  return succeeded(previous);
}

/**
 * Create a folder.
 *
 * S3 has no folders, so this writes the zero-byte marker object every S3 console writes:
 * a key ending in `/`. A listing with a delimiter then reports it as a common prefix and
 * the folder exists — until something deletes the last object under it.
 */
export async function createFolderAction(previous: FormState, formData: FormData): Promise<FormState> {
  const bucketId = String(formData.get('bucketId') ?? '');
  const prefix = normalizePrefix(String(formData.get('prefix') ?? ''));
  const name = String(formData.get('name') ?? '').trim();

  if (name === '' || name.includes('/')) {
    return failed(previous, null, 'A folder name cannot be empty or contain a slash.');
  }

  try {
    const session = await requireSession();
    const key = `${keyForUpload(prefix, name)}/`;
    const response = await apiRaw(
      `/buckets/${bucketId}/objects?key=${encodeURIComponent(key)}`,
      { method: 'PUT', body: null, contentType: 'application/octet-stream' },
      session,
    );
    if (!response.ok) {
      throw new ApiError(response.status, `The folder could not be created (${response.status}).`);
    }
  } catch (error) {
    return failed(previous, error, 'The folder could not be created.');
  }

  revalidatePath(`/buckets/${bucketId}`);
  return succeeded(previous);
}
