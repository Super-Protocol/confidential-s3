'use server';

import { revalidatePath } from 'next/cache';
import { api } from '../../lib/api';
import { type FormState, failed, succeeded } from '../../lib/form';
import type { BackStorage } from '../../lib/types';

/** `undefined` for an empty optional field, so the API leaves the stored value alone. */
function optional(formData: FormData, name: string): string | undefined {
  const value = String(formData.get(name) ?? '').trim();
  return value === '' ? undefined : value;
}

export async function createStorageAction(previous: FormState, formData: FormData): Promise<FormState> {
  try {
    await api<BackStorage>('/back-storages', {
      method: 'POST',
      body: {
        name: String(formData.get('name') ?? '').trim(),
        endpoint: String(formData.get('endpoint') ?? '').trim(),
        region: optional(formData, 'region'),
        forcePathStyle: formData.get('forcePathStyle') === 'on',
        accessKeyId: String(formData.get('accessKeyId') ?? '').trim(),
        secretAccessKey: String(formData.get('secretAccessKey') ?? ''),
      },
    });
  } catch (error) {
    return failed(previous, error, 'The back storage could not be registered.');
  }

  revalidatePath('/storages');
  return succeeded(previous);
}

/**
 * Update a registration. Credentials are optional here and the form can never show the
 * stored pair — once entered they are readable only by the gateway (ADR-001 §7) — so
 * leaving both fields empty keeps whatever is already sealed in the database.
 */
export async function updateStorageAction(previous: FormState, formData: FormData): Promise<FormState> {
  const id = String(formData.get('storageId') ?? '');

  try {
    await api<BackStorage>(`/back-storages/${id}`, {
      method: 'PATCH',
      body: {
        name: optional(formData, 'name'),
        endpoint: optional(formData, 'endpoint'),
        region: optional(formData, 'region'),
        forcePathStyle: formData.get('forcePathStyle') === 'on',
        accessKeyId: optional(formData, 'accessKeyId'),
        secretAccessKey: optional(formData, 'secretAccessKey'),
      },
    });
  } catch (error) {
    return failed(previous, error, 'The back storage could not be updated.');
  }

  revalidatePath('/storages');
  return succeeded(previous);
}

export async function deleteStorageAction(previous: FormState, formData: FormData): Promise<FormState> {
  const id = String(formData.get('storageId') ?? '');

  try {
    await api<void>(`/back-storages/${id}`, { method: 'DELETE' });
  } catch (error) {
    return failed(previous, error, 'The back storage could not be removed.');
  }

  revalidatePath('/storages');
  return succeeded(previous);
}
