'use client';

import { Badge } from '@confidential-router/ui/components/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@confidential-router/ui/components/card';
import { EmptyState } from '@confidential-router/ui/components/empty-state';
import { Boxes } from 'lucide-react';
import * as React from 'react';
import { toast } from 'sonner';
import { IDLE } from '../../lib/form';
import type { Bucket, Grant, PolicyAction, UserRole } from '../../lib/types';
import { FormMessage } from '../form-message';
import { SubmitButton } from '../submit-button';
import { setGrantAction } from './actions';

type ActionOption = { id: PolicyAction; label: string; hint: string };

/** In the order the gateway normalizes a request into (`contracts/src/policy.ts`). */
const ACTIONS: ActionOption[] = [
  { id: 'list', label: 'List', hint: 'ListObjectsV2, HeadBucket' },
  { id: 'read', label: 'Read', hint: 'GetObject, HeadObject' },
  { id: 'write', label: 'Write', hint: 'PutObject, multipart' },
  { id: 'delete', label: 'Delete', hint: 'DeleteObject(s)' },
];

/**
 * The Object Lock actions of ADR-002 §8, offered only on a bucket that has locking.
 *
 * They are independent of the four above in both directions — `write` does not imply
 * `lock_write`, and `lock_write` does not imply `write` — which is why they are a second
 * row rather than three more boxes in the first. On a bucket created without Object Lock
 * every verb they grant answers `400` or `404`, so a checkbox there would be a grant with
 * nothing behind it.
 */
const LOCK_ACTIONS: ActionOption[] = [
  { id: 'lock_read', label: 'Read locks', hint: 'GET ?object-lock, ?retention, ?legal-hold' },
  { id: 'lock_write', label: 'Set locks', hint: 'PUT ?object-lock, ?retention, ?legal-hold' },
];

/**
 * And the one that is admin-only, in the API and therefore here.
 *
 * A grant carrying `lock_bypass` is an S3 key that can override a `GOVERNANCE` retention
 * from any client, so the console's admin-only override would be worth nothing if a
 * `user` could tick this box. The control plane refuses it for a `user` whatever this
 * component renders; hiding it is so that nobody is offered a checkbox that will be
 * refused. A `user` looking at a grant that already holds it sees it as a kept badge
 * below, and a save preserves it.
 */
const ADMIN_LOCK_ACTIONS: ActionOption[] = [
  { id: 'lock_bypass', label: 'Bypass governance', hint: 'x-amz-bypass-governance-retention' },
];

function optionsFor(bucket: Bucket, role: UserRole): ActionOption[] {
  if (!bucket.objectLockEnabled) return ACTIONS;
  return role === 'admin' ? [...ACTIONS, ...LOCK_ACTIONS, ...ADMIN_LOCK_ACTIONS] : [...ACTIONS, ...LOCK_ACTIONS];
}

/**
 * The actions a grant holds that this editor has no checkbox for, for this bucket.
 *
 * Still reachable: a lock grant set through the API on a bucket without locking, which
 * nothing here can render and a save must not silently drop.
 */
function unrendered(actions: PolicyAction[], options: ActionOption[]): PolicyAction[] {
  return actions.filter((action) => !options.some((rendered) => rendered.id === action));
}

export interface GrantsEditorProps {
  accountId: string;
  buckets: Bucket[];
  grants: Grant[];
  /** Decides whether `lock_bypass` is offered at all (ADR-002 §6). */
  role: UserRole;
}

/**
 * Per-bucket grants: one row per bucket in the workspace, saved a row at a time.
 *
 * Default-deny is the model, so a bucket with nothing ticked is a bucket this key cannot
 * see at all — the row is the whole statement, and clearing it revokes.
 */
export function GrantsEditor({ accountId, buckets, grants, role }: GrantsEditorProps) {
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
        <GrantRow
          key={bucket.id}
          accountId={accountId}
          bucket={bucket}
          actions={granted.get(bucket.id) ?? []}
          role={role}
        />
      ))}
    </div>
  );
}

function GrantRow({
  accountId,
  bucket,
  actions,
  role,
}: {
  accountId: string;
  bucket: Bucket;
  actions: PolicyAction[];
  role: UserRole;
}) {
  const [state, submit] = React.useActionState(setGrantAction, IDLE);
  const options = optionsFor(bucket, role);
  const preserved = unrendered(actions, options);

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
        <CardDescription>
          Everything not ticked is denied — the policy model has no deny rules.
          {bucket.objectLockEnabled
            ? ` Object Lock on this bucket adds grants of its own: reading a retention is not reading the object, and setting one is not writing it.${
                role === 'admin'
                  ? ' Bypassing a governance retention is a third thing, and is admin-only.'
                  : ' Bypassing a governance retention is a third thing, and only an admin can grant it.'
              }`
            : ''}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form action={submit} className="flex flex-col gap-3">
          <input type="hidden" name="accountId" value={accountId} />
          <input type="hidden" name="bucketId" value={bucket.id} />
          {/*
            A save sends the whole action set, so an action this editor cannot show would
            be revoked by someone ticking an unrelated box. Carrying it as a hidden field
            keeps such a grant intact — and the badges below say it is there, so "nothing
            ticked" never means "nothing granted" without saying so.
          */}
          {preserved.map((action) => (
            <input key={action} type="hidden" name="actions" value={action} />
          ))}
          <div className="flex flex-wrap gap-2">
            {options.map((action) => (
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
          {preserved.length > 0 ? (
            <p className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
              {/* For a `user` this is where an admin's `lock_bypass` shows up: visible,
                  not tickable, and preserved by the save above. */}
              <span>Also granted, and kept by a save:</span>
              {preserved.map((action) => (
                <Badge key={action} variant="outline" className="font-mono">
                  {action}
                </Badge>
              ))}
            </p>
          ) : null}
          <FormMessage error={state.error} />
          <div className="flex flex-wrap items-center gap-2">
            <SubmitButton size="sm" pendingLabel="Saving…">
              Save {bucket.name}
            </SubmitButton>
            {actions.length > 0 ? (
              // Clearing every checkbox preserves the hidden actions, which is right for a
              // save and wrong for a revocation. This is the revocation: it drops the
              // whole grant, lock actions included.
              <SubmitButton size="sm" variant="outline" name="revoke" value="all" pendingLabel="Removing…">
                Remove all access
              </SubmitButton>
            ) : null}
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
