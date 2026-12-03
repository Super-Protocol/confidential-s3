'use client';

import { Badge } from '@confidential-router/ui/components/badge';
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
import { Lock, LockOpen } from 'lucide-react';
import * as React from 'react';
import { toast } from 'sonner';
import { IDLE } from '../../lib/form';
import { formatDate } from '../../lib/format';
import type { Bucket, ObjectLock, StorageObject, UserRole } from '../../lib/types';
import { FormMessage } from '../form-message';
import { SubmitButton } from '../submit-button';
import { setLegalHoldAction, setRetentionAction } from './actions';
import {
  canBypass,
  defaultRetainUntil,
  earliestRetainUntil,
  latestRetainUntil,
  lockBadge,
  modeLimitation,
  RETENTION_MODE_LABELS,
  RETENTION_MODE_SUMMARIES,
  SUBSET_NOTE,
} from './object-lock';

export interface ObjectLockDialogProps {
  bucket: Bucket;
  object: StorageObject;
  role: UserRole;
}

/**
 * One object's Object Lock: what holds it, and the two things that can change it.
 *
 * Retention and legal hold are separate forms rather than one, because they are separate
 * records with different rules — a hold has no date and no bypass, a retention has both
 * — and a single Save would have to decide what "leave the other alone" meant.
 *
 * Every write reports back the lock the *data plane* holds afterwards, not the values
 * that were submitted. ADR-002 §6 is explicit that a lock set while a write is in flight
 * does not protect that write, so "set the lock, then verify what it protects" is the
 * only sequence that is safe against a concurrent writer, and this dialog performs the
 * second half rather than implying it is unnecessary.
 */
export function ObjectLockDialog({ bucket, object, role }: ObjectLockDialogProps) {
  const [open, setOpen] = React.useState(false);
  const [retention, setRetention] = React.useActionState(setRetentionAction, IDLE);
  const [hold, setHold] = React.useActionState(setLegalHoldAction, IDLE);

  /**
   * The lock the data plane reported after the last successful write, or `undefined`
   * while neither form has run.
   *
   * One piece of state fed by both forms rather than a comparison between their two
   * results: each `useActionState` counts its own submissions, so "which of these two
   * happened later" is not a question their states can answer. Only one form can be
   * submitting at a time, so the effect that fires last is the one that happened last.
   */
  const [written, setWritten] = React.useState<ObjectLock | null | undefined>(undefined);
  const confirmed = written === undefined ? object.lock : written;
  const badge = lockBadge(confirmed);
  const limitation = modeLimitation(bucket);

  React.useEffect(() => {
    if (retention.status === 'ok') {
      setWritten(retention.payload as ObjectLock | null);
      toast.success('Retention stored.');
    }
  }, [retention]);
  React.useEffect(() => {
    if (hold.status === 'ok') {
      setWritten(hold.payload as ObjectLock | null);
      toast.success('Legal hold updated.');
    }
  }, [hold]);

  const compliance = confirmed?.mode === 'COMPLIANCE' && confirmed.protected;
  const earliest = compliance && confirmed?.retainUntil ? dateOnly(confirmed.retainUntil) : earliestRetainUntil();
  const latest = latestRetainUntil(bucket);

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button variant="ghost" size="icon" aria-label={`Object Lock for ${object.name}`}>
          {confirmed?.protected ? (
            <Lock className="size-4 text-warning" aria-hidden="true" />
          ) : (
            <LockOpen className="size-4 text-muted-foreground" aria-hidden="true" />
          )}
        </Button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle className="font-mono text-base">{object.name}</DialogTitle>
          <DialogDescription>{badge ? badge.detail : 'This object carries no Object Lock.'}</DialogDescription>
        </DialogHeader>

        {/* Scrollable for the reason the create form is: the retention controls, the
            legal hold and the two statements below them do not fit in 85vh. */}
        <div className="flex min-h-0 flex-1 flex-col gap-5 overflow-y-auto pr-1">
          {badge ? (
            <p className="flex items-center gap-2 text-sm">
              <Badge variant={badge.tone}>{badge.label}</Badge>
              {confirmed?.legalHold && confirmed.mode ? (
                <span className="text-muted-foreground text-xs">
                  Retention until {formatDate(confirmed.retainUntil)}
                </span>
              ) : null}
            </p>
          ) : null}

          {/* Retention. A COMPLIANCE date may only move forward, which the input's own
              `min` says before the data plane has to. */}
          {/*
            Keyed on the stored lock so that a successful write re-applies the form's
            defaults: these are uncontrolled inputs, and after an override lifted a
            retention the date field would otherwise still be showing the date it used
            to run until. A failed write leaves the key alone, so the message stays put
            next to the values that produced it.
          */}
          <form
            key={`${confirmed?.mode ?? 'none'}:${confirmed?.retainUntil ?? ''}`}
            action={setRetention}
            className="flex flex-col gap-3 border-t pt-4"
          >
            <input type="hidden" name="bucketId" value={bucket.id} />
            <input type="hidden" name="key" value={object.key} />

            <fieldset className="flex flex-col gap-2">
              <legend className="font-medium text-sm">Retention</legend>
              <div className="flex flex-wrap gap-2">
                {(['GOVERNANCE', 'COMPLIANCE'] as const).map((mode) => (
                  <div
                    key={mode}
                    className="flex items-start gap-2 rounded-md border p-2 text-sm has-checked:border-brand-border has-checked:bg-brand-muted/40"
                  >
                    <input
                      id={`retention-mode-${object.key}-${mode}`}
                      type="radio"
                      name="mode"
                      value={mode}
                      defaultChecked={(confirmed?.mode ?? bucket.defaultRetention?.mode ?? 'GOVERNANCE') === mode}
                      // A COMPLIANCE retention can be switched to nothing, so the
                      // Governance option is not offered once Compliance is in force.
                      disabled={compliance && mode === 'GOVERNANCE'}
                      aria-describedby={`retention-mode-${object.key}-${mode}-hint`}
                      className="mt-1 accent-brand"
                    />
                    <span className="flex max-w-60 flex-col gap-0.5">
                      <label htmlFor={`retention-mode-${object.key}-${mode}`} className="cursor-pointer font-medium">
                        {RETENTION_MODE_LABELS[mode]}
                      </label>
                      <span id={`retention-mode-${object.key}-${mode}-hint`} className="text-muted-foreground text-xs">
                        {RETENTION_MODE_SUMMARIES[mode]}
                      </span>
                    </span>
                  </div>
                ))}
              </div>
            </fieldset>

            <div className="flex flex-col gap-2">
              <Label htmlFor={`retain-until-${object.key}`}>Retain until (UTC)</Label>
              <Input
                id={`retain-until-${object.key}`}
                name="retainUntil"
                type="date"
                required
                min={earliest}
                {...(latest ? { max: latest } : {})}
                defaultValue={
                  confirmed?.retainUntil
                    ? dateOnly(confirmed.retainUntil)
                    : (defaultRetainUntil(bucket.defaultRetention) ?? '')
                }
              />
              <p className="text-muted-foreground text-xs">
                The lock lifts at 00:00 UTC on this date, which is how{' '}
                <span className="font-mono">aws s3api --retain-until-date</span> reads the same value.
                {latest ? ` This bucket allows at most ${bucket.maxRetentionDays} day(s) from now.` : ''}
              </p>
            </div>

            <FormMessage error={retention.error} />

            <div className="flex flex-wrap items-center gap-2">
              <SubmitButton size="sm" pendingLabel="Saving…">
                {confirmed?.mode ? 'Extend retention' : 'Set retention'}
              </SubmitButton>
              <span className="text-muted-foreground text-xs">
                {confirmed?.protected
                  ? 'A retention can be extended freely. Shortening or removing one is an override.'
                  : 'The object becomes undeletable until the date you choose.'}
              </span>
            </div>
          </form>

          {/*
            The override, and the reason it is a disclosure rather than a button: ADR-002
            §6 makes relaxing a GOVERNANCE retention separately grantable, so the console
            treats it as a separate decision — closed by default, admin-only, and never
            offered for a COMPLIANCE retention or while a legal hold is on, because
            neither is bypassable by anybody.
          */}
          {canBypass(confirmed, role) ? (
            <details className="rounded-md border border-warning/40 bg-warning/5 p-3">
              <summary className="cursor-pointer font-medium text-sm">Override this Governance retention</summary>
              <form action={setRetention} className="mt-3 flex flex-col gap-3">
                <input type="hidden" name="bucketId" value={bucket.id} />
                <input type="hidden" name="key" value={object.key} />
                <input type="hidden" name="bypassGovernance" value="true" />
                <input type="hidden" name="mode" value="GOVERNANCE" />
                <p className="text-muted-foreground text-xs">
                  Shortening or lifting a retention early is a governance bypass. It is signed with a credential issued
                  for this purpose alone, and the grant that lets it happen is created the first time it is used.
                </p>
                <div className="flex flex-col gap-2">
                  <Label htmlFor={`override-until-${object.key}`}>New date, or leave empty to lift it entirely</Label>
                  <Input
                    id={`override-until-${object.key}`}
                    name="retainUntil"
                    type="date"
                    min={earliestRetainUntil()}
                    {...(latest ? { max: latest } : {})}
                  />
                </div>
                <div className="flex items-center gap-2">
                  <SubmitButton size="sm" variant="destructive" pendingLabel="Overriding…">
                    Override retention
                  </SubmitButton>
                </div>
              </form>
            </details>
          ) : null}

          {/* Legal hold: two buttons rather than a toggle, because a toggle that submits
              on change is an irreversible action taken by a stray click. */}
          <form action={setHold} className="flex flex-col gap-3 border-t pt-4">
            <input type="hidden" name="bucketId" value={bucket.id} />
            <input type="hidden" name="key" value={object.key} />
            <p className="font-medium text-sm">Legal hold</p>
            <p className="text-muted-foreground text-xs">
              Independent of retention and with no expiry: an object whose retention lapsed yesterday is still held
              while this is on. A governance bypass does not lift it.
            </p>
            <FormMessage error={hold.error} />
            <div className="flex items-center gap-2">
              {confirmed?.legalHold ? (
                <SubmitButton size="sm" variant="outline" name="status" value="OFF" pendingLabel="Clearing…">
                  Clear legal hold
                </SubmitButton>
              ) : (
                <SubmitButton size="sm" variant="outline" name="status" value="ON" pendingLabel="Placing…">
                  Place legal hold
                </SubmitButton>
              )}
              <span className="text-muted-foreground text-xs">Currently {confirmed?.legalHold ? 'on' : 'off'}.</span>
            </div>
          </form>

          <p className="border-t pt-4 text-muted-foreground text-xs">{SUBSET_NOTE}</p>
          {limitation ? <p className="text-muted-foreground text-xs">{limitation}</p> : null}
          {role === 'admin' ? null : (
            <p className="text-muted-foreground text-xs">
              Overriding a Governance retention needs the admin role, and is not offered here.
            </p>
          )}
        </div>

        <DialogFooter>
          {/* "Done" rather than "Close": the dialog's forms have already saved whatever
              was submitted, and `DialogContent` contributes a Close of its own. */}
          <Button type="button" variant="outline" onClick={() => setOpen(false)}>
            Done
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/** `2027-01-01T00:00:00.000Z` → `2027-01-01`, which is what a date input takes. */
function dateOnly(iso: string): string {
  return iso.slice(0, 10);
}
