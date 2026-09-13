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
import { SubmitButton } from '../submit-button';
import { createBucketAction } from './actions';
import { BUCKET_MODES, needsBackend } from './bucket-modes';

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
  const [state, action] = React.useActionState(createBucketAction, IDLE);

  React.useEffect(() => {
    if (state.status === 'ok') {
      setOpen(false);
      setMode('internal');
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

        <form action={action} className="flex flex-col gap-4">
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
