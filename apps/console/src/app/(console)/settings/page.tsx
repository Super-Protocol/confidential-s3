import type { Metadata } from 'next';
import { PageHeader } from '../../../components/page-header';
import { PasswordCard } from '../../../components/settings/password-card';
import { WorkspaceCard } from '../../../components/settings/workspace-card';
import { api, requireSession } from '../../../lib/api';
import type { Workspace } from '../../../lib/types';

export const metadata: Metadata = { title: 'Settings' };

export default async function SettingsPage() {
  const session = await requireSession();
  const workspace = await api<Workspace>('/workspaces/current', {}, session);

  return (
    <>
      <PageHeader title="Settings" description="Your account, and the workspace around it." />
      <div className="flex max-w-3xl flex-col gap-6">
        <PasswordCard />
        {/* Renaming is admin-only in the API; a user sees the name rather than a form
            that would answer 403. */}
        {session.user.role === 'admin' ? (
          <WorkspaceCard workspace={workspace} />
        ) : (
          <p className="text-muted-foreground text-sm">
            You are a member of <span className="font-medium text-foreground">{workspace.name}</span>. An admin renames
            the workspace and manages who belongs to it.
          </p>
        )}
      </div>
    </>
  );
}
