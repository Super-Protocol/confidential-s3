'use server';

import { revalidatePath } from 'next/cache';
import { api } from '../../lib/api';
import { type FormState, failed, succeeded } from '../../lib/form';
import type { Workspace } from '../../lib/types';

export async function changePasswordAction(previous: FormState, formData: FormData): Promise<FormState> {
  const currentPassword = String(formData.get('currentPassword') ?? '');
  const newPassword = String(formData.get('newPassword') ?? '');

  if (newPassword !== String(formData.get('confirmPassword') ?? '')) {
    return failed(previous, null, 'The two passwords do not match.');
  }

  try {
    await api<void>('/auth/password', { method: 'POST', body: { currentPassword, newPassword } });
  } catch (error) {
    return failed(previous, error, 'The password could not be changed.');
  }

  // The session token keeps working: it is stateless and carries no password state.
  return succeeded(previous);
}

export async function renameWorkspaceAction(previous: FormState, formData: FormData): Promise<FormState> {
  try {
    await api<Workspace>('/workspaces/current', {
      method: 'PATCH',
      body: { name: String(formData.get('name') ?? '').trim() },
    });
  } catch (error) {
    return failed(previous, error, 'The workspace could not be renamed.');
  }

  revalidatePath('/', 'layout');
  return succeeded(previous);
}
