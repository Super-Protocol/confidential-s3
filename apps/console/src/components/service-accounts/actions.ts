'use server';

import { revalidatePath } from 'next/cache';
import { redirect } from 'next/navigation';
import { ApiError, api } from '../../lib/api';
import { type FormState, failed, succeeded } from '../../lib/form';
import type { Credentials, PolicyAction, ServiceAccount } from '../../lib/types';

/**
 * Create an account. The response carries the only copy of the secret key there will
 * ever be — only the salt is stored — so it travels back in the form state and the
 * screen shows it once.
 */
export async function createAccountAction(previous: FormState, formData: FormData): Promise<FormState> {
  let credentials: Credentials;
  try {
    credentials = await api<Credentials>('/service-accounts', {
      method: 'POST',
      body: {
        name: String(formData.get('name') ?? '').trim(),
        description: String(formData.get('description') ?? '').trim() || undefined,
      },
    });
  } catch (error) {
    return failed(previous, error, 'The access key could not be created.');
  }

  revalidatePath('/service-accounts');
  return succeeded(previous, credentials);
}

/**
 * Rotate. There is no overlap window: the secret is a pure function of the salt and the
 * access key, so every previously issued secret stops verifying the moment this commits.
 */
export async function rotateKeyAction(previous: FormState, formData: FormData): Promise<FormState> {
  const id = String(formData.get('accountId') ?? '');

  let credentials: Credentials;
  try {
    credentials = await api<Credentials>(`/service-accounts/${id}/keys`, { method: 'POST' });
  } catch (error) {
    return failed(previous, error, 'The key could not be rotated.');
  }

  revalidatePath('/service-accounts');
  revalidatePath(`/service-accounts/${id}`);
  return succeeded(previous, credentials);
}

export async function setAccountEnabledAction(previous: FormState, formData: FormData): Promise<FormState> {
  const id = String(formData.get('accountId') ?? '');
  const enabled = formData.get('enabled') === 'true';

  try {
    await api<ServiceAccount>(`/service-accounts/${id}`, { method: 'PATCH', body: { enabled } });
  } catch (error) {
    return failed(previous, error, 'The access key could not be updated.');
  }

  revalidatePath('/service-accounts');
  revalidatePath(`/service-accounts/${id}`);
  return succeeded(previous);
}

export async function deleteAccountAction(previous: FormState, formData: FormData): Promise<FormState> {
  const id = String(formData.get('accountId') ?? '');

  try {
    await api<void>(`/service-accounts/${id}`, { method: 'DELETE' });
  } catch (error) {
    return failed(previous, error, 'The access key could not be deleted.');
  }

  revalidatePath('/service-accounts');
  if (formData.get('returnToList')) redirect('/service-accounts');
  return succeeded(previous);
}

/**
 * Set or revoke one bucket's grant. Clearing every checkbox revokes: "may do nothing to
 * this bucket" and "has no grant on this bucket" are the same state, and offering both
 * would be a distinction without a difference.
 */
export async function setGrantAction(previous: FormState, formData: FormData): Promise<FormState> {
  const id = String(formData.get('accountId') ?? '');
  const bucketId = String(formData.get('bucketId') ?? '');
  const actions = formData.getAll('actions').map(String) as PolicyAction[];

  try {
    if (actions.length === 0) {
      await api<void>(`/service-accounts/${id}/grants/${bucketId}`, { method: 'DELETE' }).catch((error) => {
        // Revoking a grant that was never there is the state the caller asked for.
        if (error instanceof ApiError && error.status === 404) return;
        throw error;
      });
    } else {
      await api(`/service-accounts/${id}/grants/${bucketId}`, { method: 'PUT', body: { actions } });
    }
  } catch (error) {
    return failed(previous, error, 'The grant could not be saved.');
  }

  revalidatePath(`/service-accounts/${id}`);
  return succeeded(previous);
}
