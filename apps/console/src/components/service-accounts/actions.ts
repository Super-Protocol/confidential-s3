'use server';

import { digestConditions, parseDigestList } from '@confidential-s3/contracts';
import { revalidatePath } from 'next/cache';
import { redirect } from 'next/navigation';
import { ApiError, api } from '../../lib/api';
import { type FormState, failed, succeeded } from '../../lib/form';
import type { Confinement, Credentials, PolicyAction, ServiceAccount } from '../../lib/types';
import { hasUnfilledPlaceholder } from './confinement';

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

/**
 * Mint a second credential for the same key, carrying a caller's evidence token.
 *
 * Not a rotation — the credentials already in use keep working. It exists because the
 * secret is derived from the access key and the token rides inside it (ADR-001 §2): a
 * caller cannot add its own evidence to a credential it holds, so the control plane has
 * to mint the pair together. Like every other minting path, the secret comes back once.
 */
export async function mintAttestedCredentialsAction(previous: FormState, formData: FormData): Promise<FormState> {
  const id = String(formData.get('accountId') ?? '');
  const evidenceToken = String(formData.get('evidenceToken') ?? '').trim();
  const evidenceSource = String(formData.get('evidenceSource') ?? '').trim();

  if (!evidenceToken) {
    // Without a token the envelope is the plain credential the key already has, minted
    // under a heading that promises attestation. Refuse rather than issue that.
    return failed(previous, null, 'Paste the caller’s evidence token.');
  }

  let credentials: Credentials;
  try {
    credentials = await api<Credentials>(`/service-accounts/${id}/credentials`, {
      method: 'POST',
      body: { evidenceToken, evidenceSource: evidenceSource || undefined },
    });
  } catch (error) {
    return failed(previous, error, 'The attested credential could not be minted.');
  }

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
 * Set or revoke one bucket's grant.
 *
 * An empty action set revokes: "may do nothing to this bucket" and "has no grant on this
 * bucket" are the same state, and offering both would be a distinction without a
 * difference. The set is empty when the caller asked to remove access, or when the form
 * carried nothing at all — a grant whose only actions are ones the editor cannot render
 * keeps them through a save and loses them through "Remove all access", which is the
 * distinction that *does* matter.
 */
export async function setGrantAction(previous: FormState, formData: FormData): Promise<FormState> {
  const id = String(formData.get('accountId') ?? '');
  const bucketId = String(formData.get('bucketId') ?? '');
  // "Remove all access" revokes outright. A save preserves the actions the editor has no
  // checkbox for on this bucket — an Object Lock grant set through the API on a bucket
  // without locking — so clearing every box is a save of those, not a revocation; this
  // button is the revocation.
  const revoke = formData.get('revoke') === 'all';
  const actions = revoke ? [] : (formData.getAll('actions').map(String) as PolicyAction[]);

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

/**
 * Confine the key to attested callers, in either mode of ADR-001 §8.
 *
 * Simple mode sends conditions the console generates from pasted digests — the user
 * never writes a policy language. Advanced mode sends the module as typed; the control
 * plane checks it declares a package, and the gateway is what compiles it, so a module
 * that does not is refused here rather than at the first request it denies.
 */
export async function setConfinementAction(previous: FormState, formData: FormData): Promise<FormState> {
  const id = String(formData.get('accountId') ?? '');
  const mode = String(formData.get('mode') ?? '');

  let body: { mode: string; conditions?: unknown; rego?: string };
  if (mode === 'advanced') {
    const rego = String(formData.get('rego') ?? '').trim();
    if (!rego) return failed(previous, null, 'Write a Rego module, or use the simple mode.');
    if (hasUnfilledPlaceholder(rego)) {
      // The template is valid Rego that admits nobody. Saved unchanged it would lock the
      // key out of every bucket and say "saved" while doing it.
      return failed(previous, null, 'Replace the placeholder digest in the template before saving.');
    }
    body = { mode, rego };
  } else {
    const digests = parseDigestList(String(formData.get('digests') ?? ''));
    if (digests.length === 0) {
      // An empty `one_of` admits nobody: saving it would look like removing confinement
      // and do the opposite.
      return failed(previous, null, 'Paste at least one evidence digest, or remove the confinement.');
    }
    body = { mode: 'simple', conditions: digestConditions(digests) };
  }

  try {
    await api<Confinement>(`/service-accounts/${id}/policy`, { method: 'PUT', body });
  } catch (error) {
    return failed(previous, error, 'The confinement policy could not be saved.');
  }

  revalidatePath(`/service-accounts/${id}`);
  return succeeded(previous);
}

/** Remove confinement: the key admits any client again, which is the default. */
export async function removeConfinementAction(previous: FormState, formData: FormData): Promise<FormState> {
  const id = String(formData.get('accountId') ?? '');

  try {
    await api<void>(`/service-accounts/${id}/policy`, { method: 'DELETE' }).catch((error) => {
      // Already unconfined is the state the caller asked for.
      if (error instanceof ApiError && error.status === 404) return;
      throw error;
    });
  } catch (error) {
    return failed(previous, error, 'The confinement policy could not be removed.');
  }

  revalidatePath(`/service-accounts/${id}`);
  return succeeded(previous);
}
