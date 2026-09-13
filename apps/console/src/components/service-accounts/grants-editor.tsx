'use client';

import { Badge } from '@confidential-router/ui/components/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@confidential-router/ui/components/card';
import { EmptyState } from '@confidential-router/ui/components/empty-state';
import { Boxes } from 'lucide-react';
import * as React from 'react';
import { toast } from 'sonner';
import { IDLE } from '../../lib/form';
import type { Bucket, Grant, PolicyAction } from '../../lib/types';
import { FormMessage } from '../form-message';
import { SubmitButton } from '../submit-button';
import { setGrantAction } from './actions';

/** In the order the gateway normalizes a request into (`contracts/src/policy.ts`). */
const ACTIONS: { id: PolicyAction; label: string; hint: string }[] = [
  { id: 'list', label: 'List', hint: 'ListObjectsV2, HeadBucket' },
  { id: 'read', label: 'Read', hint: 'GetObject, HeadObject' },
  { id: 'write', label: 'Write', hint: 'PutObject, multipart' },
  { id: 'delete', label: 'Delete', hint: 'DeleteObject(s)' },
];

export interface GrantsEditorProps {
  accountId: string;
  buckets: Bucket[];
  grants: Grant[];
}

/**
 * Per-bucket grants: one row per bucket in the workspace, saved a row at a time.
 *
 * Default-deny is the model, so a bucket with nothing ticked is a bucket this key cannot
 * see at all — the row is the whole statement, and clearing it revokes.
 */
export function GrantsEditor({ accountId, buckets, grants }: GrantsEditorProps) {
  if (buckets.length === 0) {
    return (
      <EmptyState
        icon={<Boxes className="size-5" aria-hidden="true" />}
        title="No buckets to grant"
        description="Create a bucket first; grants are per bucket."
      />
    );
  }

  const granted = new Map(grants.map((grant) => [grant.bucketId, grant.actions]));

  return (
    <div className="flex flex-col gap-3">
      {buckets.map((bucket) => (
        <GrantRow key={bucket.id} accountId={accountId} bucket={bucket} actions={granted.get(bucket.id) ?? []} />
      ))}
    </div>
  );
}

function GrantRow({ accountId, bucket, actions }: { accountId: string; bucket: Bucket; actions: PolicyAction[] }) {
  const [state, submit] = React.useActionState(setGrantAction, IDLE);

  React.useEffect(() => {
    if (state.status === 'ok') toast.success(`Grants for ${bucket.name} saved.`);
  }, [state, bucket.name]);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 font-mono text-base">
          {bucket.name}
          {actions.length === 0 ? <Badge variant="outline">no access</Badge> : null}
        </CardTitle>
        <CardDescription>Everything not ticked is denied — the policy model has no deny rules.</CardDescription>
      </CardHeader>
      <CardContent>
        <form action={submit} className="flex flex-col gap-3">
          <input type="hidden" name="accountId" value={accountId} />
          <input type="hidden" name="bucketId" value={bucket.id} />
          <div className="flex flex-wrap gap-2">
            {ACTIONS.map((action) => (
              // As on the bucket-mode picker: the label is the action's name, and the
              // S3 calls it covers are the checkbox's description rather than part of
              // what it is called.
              <div
                key={action.id}
                className="flex items-center gap-2 rounded-md border px-3 py-2 text-sm has-checked:border-brand-border has-checked:bg-brand-muted/40"
              >
                <input
                  id={`${bucket.id}-${action.id}`}
                  type="checkbox"
                  name="actions"
                  value={action.id}
                  defaultChecked={actions.includes(action.id)}
                  aria-describedby={`${bucket.id}-${action.id}-hint`}
                  className="accent-brand"
                />
                <span className="flex flex-col">
                  <label htmlFor={`${bucket.id}-${action.id}`} className="cursor-pointer font-medium">
                    {action.label}
                  </label>
                  <span
                    id={`${bucket.id}-${action.id}-hint`}
                    className="font-mono text-[0.65rem] text-muted-foreground"
                  >
                    {action.hint}
                  </span>
                </span>
              </div>
            ))}
          </div>
          <FormMessage error={state.error} />
          <div>
            <SubmitButton size="sm" pendingLabel="Saving…">
              Save {bucket.name}
            </SubmitButton>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
