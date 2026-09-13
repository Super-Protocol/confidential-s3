'use client';

import { Badge } from '@confidential-router/ui/components/badge';
import { Button } from '@confidential-router/ui/components/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@confidential-router/ui/components/card';
import { CodeBlock } from '@confidential-router/ui/components/code-block';
import { Label } from '@confidential-router/ui/components/label';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@confidential-router/ui/components/tabs';
import { ShieldCheck } from 'lucide-react';
import * as React from 'react';
import { toast } from 'sonner';
import { IDLE } from '../../lib/form';
import type { Confinement } from '../../lib/types';
import { ConfirmAction } from '../confirm-action';
import { FormMessage } from '../form-message';
import { SubmitButton } from '../submit-button';
import { removeConfinementAction, setConfinementAction } from './actions';
import {
  conditionsPreview,
  type EditorMode,
  initialDigests,
  initialMode,
  initialRego,
  isUnrepresentableSimplePolicy,
} from './confinement';

/**
 * Caller confinement for one access key (ADR-001 §8), in the two modes the ADR calls for.
 *
 * **Simple** is the one most people want and needs no policy language: paste the evidence
 * digests you expect, and the console writes the `conditions` the gateway's built-in
 * model interprets. The preview beside the box is the policy that will be saved — a
 * generated rule the user cannot see is a rule they cannot check.
 *
 * **Advanced** is the same decision written as Rego, against the `input` documented in
 * `docs/contracts/policy-input.md`. Opening it pre-fills a module generated from
 * whatever the simple policy said, so switching modes starts from a working policy.
 *
 * Unconfined is the default and is not a gap: an unconfined key is an ordinary S3
 * credential, which is what most of them should be.
 */
export function ConfinementCard({ accountId, confinement }: { accountId: string; confinement: Confinement | null }) {
  const [mode, setMode] = React.useState<EditorMode>(initialMode(confinement));
  const [state, submit] = React.useActionState(setConfinementAction, IDLE);

  // Held here rather than in each editor: Radix unmounts the inactive tab, so a module
  // somebody typed would be regenerated from the saved policy the moment they looked at
  // the other tab.
  const [digests, setDigests] = React.useState(() => initialDigests(confinement));
  const [rego, setRego] = React.useState(() => initialRego(confinement));

  React.useEffect(() => {
    if (state.status === 'ok') toast.success('Confinement policy saved.');
  }, [state]);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <ShieldCheck className="size-4 text-brand-emphasis" aria-hidden="true" />
          Caller confinement
          {confinement === null ? (
            <Badge variant="outline">not set</Badge>
          ) : (
            <Badge variant="brand">{confinement.mode}</Badge>
          )}
        </CardTitle>
        <CardDescription>
          {confinement === null
            ? 'Any client holding this key is admitted — the behaviour of an ordinary S3 credential, and the default.'
            : 'Only a caller whose attestation evidence satisfies this policy is admitted. Evidence that cannot be fetched is a denial.'}
        </CardDescription>
      </CardHeader>

      <CardContent className="flex flex-col gap-4">
        {isUnrepresentableSimplePolicy(confinement) ? (
          <div className="flex flex-col gap-2 rounded-md border border-warning/40 bg-warning/10 p-3 text-sm">
            <p>
              This policy was written through the API and uses conditions beyond a digest list, so neither editor can
              show it. Saving from either tab replaces it — the advanced editor starts from a blank template, not from
              these conditions. Copy them somewhere first.
            </p>
            <CodeBlock title="conditions" code={JSON.stringify(confinement?.conditions, null, 2)} />
          </div>
        ) : null}

        <Tabs value={mode} onValueChange={(value) => setMode(value as EditorMode)}>
          <TabsList>
            <TabsTrigger value="simple">Simple</TabsTrigger>
            <TabsTrigger value="advanced">Advanced</TabsTrigger>
          </TabsList>

          <TabsContent value="simple">
            <SimpleEditor
              accountId={accountId}
              digests={digests}
              onChange={setDigests}
              submit={submit}
              error={state.error}
            />
          </TabsContent>

          <TabsContent value="advanced">
            <AdvancedEditor accountId={accountId} rego={rego} onChange={setRego} submit={submit} error={state.error} />
          </TabsContent>
        </Tabs>

        {confinement === null ? null : (
          <div className="flex justify-end border-t pt-4">
            <ConfirmAction
              action={removeConfinementAction}
              fields={{ accountId }}
              title="Remove confinement?"
              description="The key goes back to admitting any client that holds it, which is the default for an ordinary S3 credential. Its bucket grants are unaffected."
              confirmLabel="Remove confinement"
              pendingLabel="Removing…"
              successMessage="Confinement removed."
              trigger={<Button variant="ghost">Remove confinement</Button>}
            />
          </div>
        )}
      </CardContent>
    </Card>
  );
}

type EditorProps = {
  accountId: string;
  submit: (formData: FormData) => void;
  error: string | null;
};

function SimpleEditor({
  accountId,
  digests,
  onChange,
  submit,
  error,
}: EditorProps & { digests: string; onChange: (value: string) => void }) {
  const preview = conditionsPreview(digests);

  return (
    <form action={submit} className="flex flex-col gap-3">
      <input type="hidden" name="accountId" value={accountId} />
      <input type="hidden" name="mode" value="simple" />

      <div className="flex flex-col gap-2">
        <Label htmlFor="confinement-digests">Expected evidence digests</Label>
        <textarea
          id="confinement-digests"
          name="digests"
          rows={4}
          spellCheck={false}
          value={digests}
          onChange={(event) => onChange(event.target.value)}
          aria-describedby="confinement-digests-hint"
          placeholder={'sha256:…\nsha256:…'}
          className="w-full rounded-md border bg-transparent p-3 font-mono text-sm focus-visible:border-brand-border focus-visible:outline-none"
        />
        <p id="confinement-digests-hint" className="text-muted-foreground text-sm">
          One per line. A caller is admitted when the digest in its attestation evidence is one of these — typically
          copied from a marketplace listing, though a caller need not come from one.
        </p>
      </div>

      {preview ? <CodeBlock title="conditions" code={preview} /> : null}

      <FormMessage error={error} />
      <div>
        <SubmitButton size="sm" pendingLabel="Saving…">
          Save policy
        </SubmitButton>
      </div>
    </form>
  );
}

function AdvancedEditor({
  accountId,
  rego,
  onChange,
  submit,
  error,
}: EditorProps & { rego: string; onChange: (value: string) => void }) {
  return (
    <form action={submit} className="flex flex-col gap-3">
      <input type="hidden" name="accountId" value={accountId} />
      <input type="hidden" name="mode" value="advanced" />

      <div className="flex flex-col gap-2">
        <Label htmlFor="confinement-rego">Rego module</Label>
        <textarea
          id="confinement-rego"
          name="rego"
          rows={16}
          spellCheck={false}
          value={rego}
          onChange={(event) => onChange(event.target.value)}
          aria-describedby="confinement-rego-hint"
          className="w-full rounded-md border bg-transparent p-3 font-mono text-sm focus-visible:border-brand-border focus-visible:outline-none"
        />
        <p id="confinement-rego-hint" className="text-muted-foreground text-sm">
          Evaluated against the documented <code className="font-mono">input</code> — subject, object, action, evidence
          — and combined with this key’s bucket grants, so a module can narrow them but never widen them. Anything that
          is not an explicit <code className="font-mono">true</code> denies, including a module that fails to compile.
        </p>
      </div>

      <FormMessage error={error} />
      <div>
        <SubmitButton size="sm" pendingLabel="Saving…">
          Save policy
        </SubmitButton>
      </div>
    </form>
  );
}
