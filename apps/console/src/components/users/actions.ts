'use server';

import { revalidatePath } from 'next/cache';
import { api } from '../../lib/api';
import { type FormState, failed, succeeded } from '../../lib/form';
import type { Invite, User, UserRole, UserStatus } from '../../lib/types';

/**
 * Invite a member. The response carries a one-time token, shown once: there is no
 * mailer on this deployment (ADR-001 §7), so an admin passes it on out of band.
 */
export async function inviteUserAction(previous: FormState, formData: FormData): Promise<FormState> {
  let invite: Invite;
  try {
    invite = await api<Invite>('/users', {
      method: 'POST',
      body: {
        email: String(formData.get('email') ?? '').trim(),
        role: String(formData.get('role') ?? 'user') as UserRole,
      },
    });
  } catch (error) {
    return failed(previous, error, 'The member could not be invited.');
  }

  revalidatePath('/users');
  return succeeded(previous, invite);
}

/** Re-arm a token: the invite resend and the password reset, which are one thing here. */
export async function reinviteUserAction(previous: FormState, formData: FormData): Promise<FormState> {
  const id = String(formData.get('userId') ?? '');

  let invite: Invite;
  try {
    invite = await api<Invite>(`/users/${id}/invite`, { method: 'POST' });
  } catch (error) {
    return failed(previous, error, 'A new token could not be issued.');
  }

  revalidatePath('/users');
  return succeeded(previous, invite);
}

export async function updateUserAction(previous: FormState, formData: FormData): Promise<FormState> {
  const id = String(formData.get('userId') ?? '');
  const role = formData.get('role');
  const status = formData.get('status');

  try {
    await api<User>(`/users/${id}`, {
      method: 'PATCH',
      body: {
        ...(role ? { role: String(role) as UserRole } : {}),
        ...(status ? { status: String(status) as Exclude<UserStatus, 'invited'> } : {}),
      },
    });
  } catch (error) {
    return failed(previous, error, 'The member could not be updated.');
  }

  revalidatePath('/users');
  return succeeded(previous);
}

export async function removeUserAction(previous: FormState, formData: FormData): Promise<FormState> {
  const id = String(formData.get('userId') ?? '');

  try {
    await api<void>(`/users/${id}`, { method: 'DELETE' });
  } catch (error) {
    return failed(previous, error, 'The member could not be removed.');
  }

  revalidatePath('/users');
  return succeeded(previous);
}
