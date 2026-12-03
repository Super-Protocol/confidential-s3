'use server';

import { revalidatePath } from 'next/cache';
import { ApiError, api, apiRaw, requireSession } from '../../lib/api';
import { type FormState, failed, succeeded } from '../../lib/form';
import { keyForUpload, normalizePrefix } from '../../lib/object-paths';
import type { DeleteResult, ObjectLock, RetentionMode } from '../../lib/types';

export async function deleteObjectsAction(previous: FormState, formData: FormData): Promise<FormState> {
  const bucketId = String(formData.get('bucketId') ?? '');
  const keys = formData.getAll('key').map(String).filter(Boolean);
  // Only ever set by the bypass dialog, which an admin reaches as a second step. The
  // control plane refuses it for any other role rather than trusting this field.
  const bypassGovernance = formData.get('bypassGovernance') === 'true';

  if (keys.length === 0) {
    return failed(previous, null, 'Nothing was selected to delete.');
  }

  try {
    const result = await api<DeleteResult>(`/buckets/${bucketId}/objects/delete`, {
      method: 'POST',
      body: { keys, ...(bypassGovernance ? { bypassGovernance: true } : {}) },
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

/**
 * Set, extend or remove a retention (ADR-002 §6).
 *
 * `mode` absent is the removal, which is the request that needs a governance bypass and
 * which a `COMPLIANCE` retention refuses outright — the data plane decides that, not
 * this action.
 *
 * The date arrives from a `<input type="date">` and is sent as midnight UTC on that day,
 * which is how `aws s3api --retain-until-date 2027-01-01` reads the same value. The form
 * says so, because "until the 1st" and "through the 1st" are a day apart.
 */
export async function setRetentionAction(previous: FormState, formData: FormData): Promise<FormState> {
  const bucketId = String(formData.get('bucketId') ?? '');
  const key = String(formData.get('key') ?? '');
  const mode = String(formData.get('mode') ?? '') as RetentionMode | '';
  const date = String(formData.get('retainUntil') ?? '').trim();
  const bypassGovernance = formData.get('bypassGovernance') === 'true';
  // No date on the override form means "lift it entirely", which is the one request that
  // removes a retention. On the ordinary form a missing date is a missing field.
  const remove = bypassGovernance && date === '';

  if (!remove && (mode === '' || date === '')) {
    return failed(previous, null, 'A retention needs a mode and a date.');
  }

  let confirmed: { lock: ObjectLock | null };
  try {
    confirmed = await api<{ lock: ObjectLock | null }>(`/buckets/${bucketId}/objects/retention`, {
      method: 'PUT',
      body: {
        key,
        ...(remove ? {} : { mode, retainUntil: `${date}T00:00:00.000Z` }),
        ...(bypassGovernance ? { bypassGovernance: true } : {}),
      },
    });
  } catch (error) {
    return failed(previous, error, 'The retention could not be changed.');
  }

  revalidatePath(`/buckets/${bucketId}`);
  // The confirmed lock, read back from the data plane, is what the dialog reports — not
  // the values that were submitted. ADR-002 §6: setting a lock and verifying what it
  // protects are two steps, and only the second one is evidence.
  return succeeded(previous, confirmed.lock);
}

/** Turn a legal hold on or off. A hold has no expiry and no bypass (ADR-002 §6). */
export async function setLegalHoldAction(previous: FormState, formData: FormData): Promise<FormState> {
  const bucketId = String(formData.get('bucketId') ?? '');
  const key = String(formData.get('key') ?? '');
  const status = formData.get('status') === 'ON' ? 'ON' : 'OFF';

  let confirmed: { lock: ObjectLock | null };
  try {
    confirmed = await api<{ lock: ObjectLock | null }>(`/buckets/${bucketId}/objects/legal-hold`, {
      method: 'PUT',
      body: { key, status },
    });
  } catch (error) {
    return failed(previous, error, 'The legal hold could not be changed.');
  }

  revalidatePath(`/buckets/${bucketId}`);
  return succeeded(previous, confirmed.lock);
}
