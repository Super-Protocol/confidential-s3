'use client';

import { Button } from '@confidential-router/ui/components/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@confidential-router/ui/components/dialog';
import { Input } from '@confidential-router/ui/components/input';
import { Label } from '@confidential-router/ui/components/label';
import { Plus } from 'lucide-react';
import * as React from 'react';
import { toast } from 'sonner';
import { IDLE } from '../../lib/form';
import type { BackStorage, BucketMode } from '../../lib/types';
import { FormMessage } from '../form-message';
import { RETENTION_MODE_LABELS, RETENTION_MODE_SUMMARIES, SUBSET_NOTE } from '../objects/object-lock';
import { SubmitButton } from '../submit-button';
import { createBucketAction } from './actions';
import { BUCKET_MODES, needsBackend } from './bucket-modes';

/**
 * What the ceiling starts at when Object Lock is switched on.
 *
 * ADR-002 §6.1 recommends a finite default rather than "unlimited": a `COMPLIANCE`
 * retention is the one thing in this product that no credential can undo, so a buggy
 * script or a stolen `lock_write` key would otherwise turn into an unbounded,
 * unrecoverable storage bill. It can be raised afterwards and never lowered, so starting
 * low costs the reader one edit and starting at nothing costs them the bill.
 */
const DEFAULT_MAX_RETENTION_DAYS = 365;

export interface CreateBucketDialogProps {
  /** The backends an admin has registered. Empty is normal and not an error. */
  storages: BackStorage[];
}

/**
 * Create a bucket: a name, a mode, and — for the two external modes — which registered
 * backend holds it.
 *
 * Internal is always offered and is the default (ADR-001 §3): it needs no registration,
 * and it is the only mode whose bytes never leave the confidential environment.
 */
export function CreateBucketDialog({ storages }: CreateBucketDialogProps) {
  const [open, setOpen] = React.useState(false);
  const [mode, setMode] = React.useState<BucketMode>('internal');
  const [objectLock, setObjectLock] = React.useState(false);
  const [defaultRule, setDefaultRule] = React.useState(false);
  const [state, action] = React.useActionState(createBucketAction, IDLE);

  React.useEffect(() => {
    if (state.status === 'ok') {
      setOpen(false);
      setMode('internal');
      setObjectLock(false);
      setDefaultRule(false);
      toast.success('Bucket created.');
    }
  }, [state]);

  const backendRequired = needsBackend(mode);

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button variant="brand">
          <Plus aria-hidden="true" /> New bucket
        </Button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>New bucket</DialogTitle>
          <DialogDescription>
            The mode is fixed at creation — the three store bytes in different places and in different shapes, so
            changing it later would be a migration of the data, not an edit.
          </DialogDescription>
        </DialogHeader>

        {/*
          `DialogContent` caps itself at 85vh and does not scroll, so this form has to:
          with Object Lock switched on it is taller than a laptop viewport, and a field
          that is merely clipped is a field nobody can fill in.
        */}
        <form action={action} className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto pr-1">
          <div className="flex flex-col gap-2">
            <Label htmlFor="bucket-name">Name</Label>
            <Input
              id="bucket-name"
              name="name"
              required
              placeholder="photos"
              autoComplete="off"
              className="font-mono"
            />
            <p className="text-muted-foreground text-xs">
              Lowercase letters, digits, dots and hyphens — an S3 client addresses this name directly, so it is unique
              across the deployment.
            </p>
          </div>

          {/* Radio inputs rather than a select: the choice is the important one on this
              form and each option needs a sentence of explanation next to it. */}
          <fieldset className="flex flex-col gap-2">
            <legend className="mb-2 font-medium text-sm">Mode</legend>
            <div className="flex flex-col gap-2">
              {BUCKET_MODES.map((option) => (
                // The label wraps the mode's name only, and the sentence explaining it
                // is the radio's *description*. A label around both would make the
                // control's accessible name a paragraph.
                <div
                  key={option.id}
                  className="flex items-start gap-3 rounded-md border p-3 text-sm has-checked:border-brand-border has-checked:bg-brand-muted/40"
                >
                  <input
                    id={`mode-${option.id}`}
                    type="radio"
                    name="mode"
                    value={option.id}
                    checked={mode === option.id}
                    onChange={() => setMode(option.id)}
                    aria-describedby={`mode-${option.id}-summary`}
                    className="mt-0.5 accent-brand"
                  />
                  <span className="flex flex-col gap-0.5">
                    <label htmlFor={`mode-${option.id}`} className="cursor-pointer font-medium">
                      {option.name}
                    </label>
                    <span id={`mode-${option.id}-summary`} className="text-muted-foreground text-xs">
                      {option.summary}
                    </span>
                  </span>
                </div>
              ))}
            </div>
          </fieldset>

          {backendRequired ? (
            storages.length === 0 ? (
              <p className="rounded-md border border-warning/40 bg-warning/10 p-3 text-sm">
                No back storage is registered in this workspace yet. An admin registers one under{' '}
                <span className="font-medium">Back storages</span> before an external bucket can be created.
              </p>
            ) : (
              <div className="flex flex-col gap-4">
                <div className="flex flex-col gap-2">
                  <Label htmlFor="backStorageId">Back storage</Label>
                  <select
                    id="backStorageId"
                    name="backStorageId"
                    required
                    defaultValue=""
                    className="h-9 rounded-md border bg-transparent px-3 py-1 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 dark:bg-input/30"
                  >
                    <option value="" disabled>
                      Choose a registered backend
                    </option>
                    {storages.map((storage) => (
                      <option key={storage.id} value={storage.id}>
                        {storage.name} — {storage.endpoint}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="flex flex-col gap-2">
                  <Label htmlFor="backendBucket">Bucket on the backend</Label>
                  <Input id="backendBucket" name="backendBucket" required className="font-mono" autoComplete="off" />
                  <p className="text-muted-foreground text-xs">
                    {mode === 'external'
                      ? 'Existing content in this bucket stays readable through the gateway.'
                      : 'Only ciphertext is written, under __swarm_encrypted/. Content already in the bucket is not adopted.'}
                  </p>
                </div>
              </div>
            )
          ) : null}

          {/*
            Object Lock, and the fact that this form is the only place it can be set.
            ADR-002 §10 keeps AWS's and MinIO's restriction: a bucket created without
            locking cannot be converted, and the answer to "I need locking on this one" is
            a new bucket. Saying so here is the difference between a reader finding the
            setting and a reader looking for it on a bucket that can never have it.
          */}
          <fieldset className="flex flex-col gap-3 rounded-md border p-3">
            <legend className="px-1 font-medium text-sm">Object Lock</legend>

            <div className="flex items-start gap-3">
              <input
                id="objectLockEnabled"
                type="checkbox"
                name="objectLockEnabled"
                value="true"
                checked={objectLock}
                onChange={(event) => setObjectLock(event.target.checked)}
                aria-describedby="objectLockEnabled-hint"
                className="mt-0.5 accent-brand"
              />
              <span className="flex flex-col gap-0.5">
                <label htmlFor="objectLockEnabled" className="cursor-pointer font-medium text-sm">
                  Enable Object Lock — only possible now
                </label>
                <span id="objectLockEnabled-hint" className="text-muted-foreground text-xs">
                  Locked objects cannot be deleted or overwritten until their retention expires. This cannot be turned
                  on later: a bucket created without it has to be replaced.
                </span>
              </span>
            </div>

            {objectLock ? (
              <div className="flex flex-col gap-4 border-t pt-3">
                <div className="flex flex-col gap-2">
                  <Label htmlFor="maxRetentionDays">Maximum retention period (days)</Label>
                  <Input
                    id="maxRetentionDays"
                    name="maxRetentionDays"
                    type="number"
                    min={1}
                    max={36500}
                    defaultValue={DEFAULT_MAX_RETENTION_DAYS}
                    required
                  />
                  <p className="text-muted-foreground text-xs">
                    The longest any single lock on this bucket may run. It can be raised later and never lowered — a
                    Compliance retention cannot be shortened by anyone, so this is what bounds how much storage one
                    mistake can make permanent.
                  </p>
                </div>

                <div className="flex items-start gap-3">
                  <input
                    id="withDefaultRetention"
                    type="checkbox"
                    checked={defaultRule}
                    onChange={(event) => setDefaultRule(event.target.checked)}
                    aria-describedby="withDefaultRetention-hint"
                    className="mt-0.5 accent-brand"
                  />
                  <span className="flex flex-col gap-0.5">
                    <label htmlFor="withDefaultRetention" className="cursor-pointer font-medium text-sm">
                      Lock every new object by default
                    </label>
                    <span id="withDefaultRetention-hint" className="text-muted-foreground text-xs">
                      Applied to objects written afterwards, and only when the writer asks for no lock of its own.
                      Editable after creation, unlike the flag above.
                    </span>
                  </span>
                </div>

                {defaultRule ? (
                  <div className="flex flex-col gap-3 pl-6">
                    <div className="flex flex-col gap-2">
                      <Label htmlFor="defaultRetentionMode">Default retention mode</Label>
                      <select
                        id="defaultRetentionMode"
                        name="defaultRetentionMode"
                        defaultValue="GOVERNANCE"
                        className="h-9 rounded-md border bg-transparent px-3 py-1 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 dark:bg-input/30"
                      >
                        {(['GOVERNANCE', 'COMPLIANCE'] as const).map((retentionMode) => (
                          <option key={retentionMode} value={retentionMode}>
                            {RETENTION_MODE_LABELS[retentionMode]}
                          </option>
                        ))}
                      </select>
                      <p className="text-muted-foreground text-xs">{RETENTION_MODE_SUMMARIES.COMPLIANCE}</p>
                    </div>
                    <div className="flex flex-col gap-2">
                      <Label htmlFor="defaultRetentionDays">Default retention length (days)</Label>
                      <Input
                        id="defaultRetentionDays"
                        name="defaultRetentionDays"
                        type="number"
                        min={1}
                        max={36500}
                        defaultValue={30}
                        required
                      />
                    </div>
                  </div>
                ) : null}

                <p className="text-muted-foreground text-xs">{SUBSET_NOTE}</p>
              </div>
            ) : null}
          </fieldset>

          <FormMessage error={state.error} />

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <SubmitButton variant="brand" pendingLabel="Creating…" disabled={backendRequired && storages.length === 0}>
              Create bucket
            </SubmitButton>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
