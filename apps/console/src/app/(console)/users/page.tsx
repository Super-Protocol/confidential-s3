import type { Metadata } from 'next';
import { PageHeader } from '../../../components/page-header';
import { InviteDialog } from '../../../components/users/invite-dialog';
import { UserTable } from '../../../components/users/user-table';
import { api, requireSession } from '../../../lib/api';
import type { User } from '../../../lib/types';

export const metadata: Metadata = { title: 'Members' };

export default async function UsersPage() {
  const session = await requireSession();
  // Admin-only in the API too, so a `user` who guesses the URL gets a 403 rather than a
  // page the navigation merely declined to link.
  const users = await api<User[]>('/users', {}, session);

  return (
    <>
      <PageHeader
        title="Members"
        description="Who can sign in to this console. Machine clients use access keys instead, which are managed separately."
        action={<InviteDialog />}
      />
      <UserTable users={users} currentUserId={session.user.id} />
    </>
  );
}
