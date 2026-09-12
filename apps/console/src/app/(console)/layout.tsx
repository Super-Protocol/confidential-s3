import { AppShell } from '../../components/app-shell';
import { api, requireSession } from '../../lib/api';
import type { Workspace } from '../../lib/types';

/**
 * Everything behind a session. The guard is here rather than in middleware because the
 * layout has to fetch the workspace anyway, and one server round trip that both
 * authenticates and renders beats a redirect decided from a cookie's mere presence.
 */
export default async function ConsoleLayout({ children }: { children: React.ReactNode }) {
  const session = await requireSession();
  const workspace = await api<Workspace>('/workspaces/current', {}, session);

  return (
    <AppShell email={session.user.email} role={session.user.role} workspaceName={workspace.name}>
      {children}
    </AppShell>
  );
}
