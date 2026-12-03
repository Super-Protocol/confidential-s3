'use client';

import { Badge } from '@confidential-router/ui/components/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@confidential-router/ui/components/card';
import { Input } from '@confidential-router/ui/components/input';
import { Label } from '@confidential-router/ui/components/label';
import * as React from 'react';
import { toast } from 'sonner';
import { IDLE } from '../../lib/form';
import type { Bucket } from '../../lib/types';
import { FormMessage } from '../form-message';
import { describeDefaultRetention, modeLimitation, RETENTION_MODE_LABELS, SUBSET_NOTE } from '../objects/object-lock';
import { SubmitButton } from '../submit-button';
import { updateObjectLockAction } from './actions';

export interface ObjectLockCardProps {
  bucket: Bucket;
}

/**
 * A bucket's Object Lock settings, and the two claims the product has to make next to
 * them.
 *
 * ADR-002 §11 requires both in the console and not only in a document: an `external`
 * bucket's protection ends where the gateway's monopoly on its backend ends, and Object
 * Lock protects objects rather than the deployment — whoever can destroy the deployment
 * destroys the data and the locks together. The second one is what bounds `COMPLIANCE`
 * here, which is why the card states it even for an `internal` bucket.
 */
export function ObjectLockCard({ bucket }: ObjectLockCardProps) {
  const [state, submit] = React.useActionState(updateObjectLockAction, IDLE);
  const limitation = modeLimitation(bucket);

  React.useEffect(() => {
    if (state.status === 'ok') toast.success('Object Lock settings saved.');
  }, [state]);

  if (!bucket.objectLockEnabled) {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            Object Lock
            <Badge variant="secondary">Off</Badge>
          </CardTitle>
          <CardDescription>
            This bucket was created without Object Lock, and locking cannot be enabled on an existing bucket — the same
            restriction AWS and MinIO have. A bucket that needs retention has to be created with it.
          </CardDescription>
        </CardHeader>
      </Card>
    );
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          Object Lock
          <Badge variant="success">On</Badge>
        </CardTitle>
        <CardDescription>{SUBSET_NOTE}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-5">
        <dl className="grid gap-3 sm:grid-cols-2">
          <div className="flex flex-col gap-0.5">
            <dt className="text-muted-foreground text-xs">Maximum retention period</dt>
            <dd className="text-sm">
              {bucket.maxRetentionDays === null ? (
                <span className="flex flex-col gap-0.5">
                  <span>No ceiling</span>
                  <span className="text-muted-foreground text-xs">
                    A Compliance retention set on this bucket can run for as long as the caller asks, and no credential
                    can shorten it. Setting a ceiling tightens that and cannot touch a lock already in force.
                  </span>
                </span>
              ) : (
                `${bucket.maxRetentionDays} day(s)`
              )}
            </dd>
          </div>
          <div className="flex flex-col gap-0.5">
            <dt className="text-muted-foreground text-xs">Default retention rule</dt>
            <dd className="text-sm">{describeDefaultRetention(bucket.defaultRetention)}</dd>
          </div>
        </dl>

        {/*
          Open to both roles, because the control plane's `PATCH :id/object-lock` is: a
          `user` creates buckets here and owns what is in them. The one thing in this
          feature that the signed-in role decides is a governance bypass, which lives on
          the object itself and is admin-only.
        */}
        <form action={submit} className="flex flex-col gap-4 border-t pt-4">
          <input type="hidden" name="bucketId" value={bucket.id} />

          <div className="flex flex-col gap-2">
            <Label htmlFor="maxRetentionDays">Maximum retention period (days)</Label>
            <Input
              id="maxRetentionDays"
              name="maxRetentionDays"
              type="number"
              min={bucket.maxRetentionDays ?? 1}
              max={36500}
              defaultValue={bucket.maxRetentionDays ?? ''}
              placeholder="no ceiling"
            />
            <p className="text-muted-foreground text-xs">
              Raisable only. Lowering it would shorten locks already in force, so the control plane refuses it.
            </p>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="flex flex-col gap-2">
              <Label htmlFor="defaultRetentionMode">Default retention mode</Label>
              <select
                id="defaultRetentionMode"
                name="defaultRetentionMode"
                defaultValue={bucket.defaultRetention?.mode ?? ''}
                className="h-9 rounded-md border bg-transparent px-3 py-1 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 dark:bg-input/30"
              >
                <option value="">Leave unchanged</option>
                {(['GOVERNANCE', 'COMPLIANCE'] as const).map((mode) => (
                  <option key={mode} value={mode}>
                    {RETENTION_MODE_LABELS[mode]}
                  </option>
                ))}
                <option value="none">No default rule</option>
              </select>
            </div>
            <div className="flex flex-col gap-2">
              <Label htmlFor="defaultRetentionDays">Default retention length (days)</Label>
              <Input
                id="defaultRetentionDays"
                name="defaultRetentionDays"
                type="number"
                min={1}
                max={36500}
                defaultValue={bucket.defaultRetention?.days ?? ''}
              />
            </div>
          </div>
          <p className="text-muted-foreground text-xs">
            A changed rule applies to objects written afterwards. It never touches a lock an object already carries.
            {bucket.defaultRetention?.years !== null && bucket.defaultRetention !== null
              ? ' This bucket’s rule is set in years, which an S3 client can also express; this form writes days. Leave the day count empty to keep the rule as it is.'
              : ''}
          </p>

          <FormMessage error={state.error} />
          <div>
            <SubmitButton size="sm" pendingLabel="Saving…">
              Save Object Lock settings
            </SubmitButton>
          </div>
        </form>

        <div className="flex flex-col gap-2 border-t pt-4 text-muted-foreground text-xs">
          {limitation ? <p>{limitation}</p> : null}
          <p>
            Object Lock protects objects, not the deployment. Retention and legal-hold records live in this deployment’s
            database, beside its encryption keys: destroying the deployment or its storage volume destroys the data and
            the locks together. What it guarantees is that no object can be selectively and silently replaced or erased
            before its date by anyone holding S3 credentials. Back up accordingly.
          </p>
        </div>
      </CardContent>
    </Card>
  );
}
