'use client';

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@confidential-router/ui/components/card';
import { Input } from '@confidential-router/ui/components/input';
import { Label } from '@confidential-router/ui/components/label';
import * as React from 'react';
import { toast } from 'sonner';
import { IDLE } from '../../lib/form';
import type { Workspace } from '../../lib/types';
import { FormMessage } from '../form-message';
import { SubmitButton } from '../submit-button';
import { renameWorkspaceAction } from './actions';

export function WorkspaceCard({ workspace }: { workspace: Workspace }) {
  const [state, action] = React.useActionState(renameWorkspaceAction, IDLE);

  React.useEffect(() => {
    if (state.status === 'ok') toast.success('Workspace renamed.');
  }, [state]);

  return (
    <Card>
      <CardHeader>
        <CardTitle>Workspace</CardTitle>
        <CardDescription>
          The name shown in this console. The slug (<span className="font-mono">{workspace.slug}</span>) is fixed — it
          was set when the deployment bootstrapped.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form action={action} className="flex max-w-sm flex-col gap-4">
          <div className="flex flex-col gap-2">
            <Label htmlFor="workspace-name">Name</Label>
            <Input id="workspace-name" name="name" required defaultValue={workspace.name} autoComplete="off" />
          </div>
          <FormMessage error={state.error} />
          <div>
            <SubmitButton pendingLabel="Saving…">Save</SubmitButton>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
