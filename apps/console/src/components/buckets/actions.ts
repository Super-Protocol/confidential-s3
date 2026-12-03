'use server';

import { revalidatePath } from 'next/cache';
import { redirect } from 'next/navigation';
import { api } from '../../lib/api';
import { type FormState, failed, succeeded } from '../../lib/form';
import type { Bucket, BucketMode, RetentionMode } from '../../lib/types';

export async function createBucketAction(previous: FormState, formData: FormData): Promise<FormState> {
  const mode = String(formData.get('mode') ?? 'internal') as BucketMode;
  const backStorageId = String(formData.get('backStorageId') ?? '').trim();
  const backendBucket = String(formData.get('backendBucket') ?? '').trim();
  // Object Lock is settable here and nowhere else (ADR-002 §10), so these three fields
  // exist on the create form alone.
  const objectLockEnabled = formData.get('objectLockEnabled') === 'true';
  const maxRetentionDays = Number(formData.get('maxRetentionDays') ?? '');
  const defaultRetentionMode = String(formData.get('defaultRetentionMode') ?? '') as RetentionMode | '';
  const defaultRetentionDays = Number(formData.get('defaultRetentionDays') ?? '');

  try {
    await api<Bucket>('/buckets', {
      method: 'POST',
      body: {
        name: String(formData.get('name') ?? '').trim(),
        mode,
        // The control plane rejects a backend on an internal bucket rather than
        // ignoring it, so the fields are omitted and not blanked.
        ...(mode === 'internal' ? {} : { backStorageId, backendBucket }),
        // Same rule for the lock fields: a ceiling or a default rule without the flag is
        // refused rather than stored, so they travel together or not at all.
        ...(objectLockEnabled
          ? {
              objectLockEnabled: true,
              ...(Number.isFinite(maxRetentionDays) && maxRetentionDays > 0 ? { maxRetentionDays } : {}),
              ...(defaultRetentionMode !== '' && Number.isFinite(defaultRetentionDays) && defaultRetentionDays > 0
                ? { defaultRetention: { mode: defaultRetentionMode, days: defaultRetentionDays } }
                : {}),
            }
          : {}),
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

/**
 * The two things a lock-enabled bucket accepts after creation (ADR-002 §6.1, §10): its
 * default retention rule, and a *raise* of its retention ceiling.
 *
 * Lowering the ceiling is not expressible here because the control plane refuses it —
 * lowering it would be a way to shorten locks already in force, which is the one thing a
 * ceiling exists to prevent. The console does not hide that refusal behind a disabled
 * field; it sends the request and shows what came back, so the rule is read from one
 * place.
 */
export async function updateObjectLockAction(previous: FormState, formData: FormData): Promise<FormState> {
  const bucketId = String(formData.get('bucketId') ?? '');
  const days = Number(formData.get('maxRetentionDays') ?? '');
  const mode = String(formData.get('defaultRetentionMode') ?? '') as RetentionMode | '' | 'none';
  const ruleDays = Number(formData.get('defaultRetentionDays') ?? '');

  const body: Record<string, unknown> = {};
  if (Number.isFinite(days) && days > 0) body.maxRetentionDays = days;
  // `null` removes the rule; an absent field leaves it alone, so a request that only
  // raises the ceiling does not silently clear the rule.
  if (mode === 'none') {
    body.defaultRetention = null;
  } else if (mode !== '' && Number.isFinite(ruleDays) && ruleDays > 0) {
    body.defaultRetention = { mode, days: ruleDays };
  }

  if (Object.keys(body).length === 0) {
    return failed(previous, null, 'Nothing to change.');
  }

  try {
    await api<Bucket>(`/buckets/${bucketId}/object-lock`, { method: 'PATCH', body });
  } catch (error) {
    return failed(previous, error, 'The Object Lock settings could not be changed.');
  }

  revalidatePath(`/buckets/${bucketId}`);
  revalidatePath('/buckets');
  return succeeded(previous);
}
