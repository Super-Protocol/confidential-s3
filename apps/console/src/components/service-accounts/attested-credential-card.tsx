'use client';

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@confidential-router/ui/components/card';
import { Input } from '@confidential-router/ui/components/input';
import { Label } from '@confidential-router/ui/components/label';
import { BadgeCheck } from 'lucide-react';
import * as React from 'react';
import { IDLE } from '../../lib/form';
import type { Credentials } from '../../lib/types';
import { FormMessage } from '../form-message';
import { SubmitButton } from '../submit-button';
import { mintAttestedCredentialsAction } from './actions';
import { CredentialsPanel } from './credentials-panel';

export interface AttestedCredentialCardProps {
  accountId: string;
  /** This cloud's evidence service, pre-filled. Null when the deployment names none. */
  defaultEvidenceSource: string | null;
  /** Only to say whether the credential minted here would currently be admitted. */
  confined: boolean;
}

/**
 * Issue a credential that carries a caller's attestation evidence — the other half of
 * the confinement flow, and the reason a confined key is usable at all.
 *
 * `secret_key = HMAC-SHA256(salt, access_key)` and the evidence token sits *inside* the
 * access key (ADR-001 §2). So the two cannot be assembled separately: a caller holding
 * an ordinary credential cannot append its token and keep signing, because the secret it
 * has verifies only the envelope it was minted for. Only this deployment knows the salt,
 * so minting the pair is something only it can do — which is why a confined key was, up
 * to now, unreachable through the console at all.
 *
 * Nothing here rotates: what comes back is an additional credential for the same key,
 * alongside the plain one it already issued.
 */
export function AttestedCredentialCard({ accountId, defaultEvidenceSource, confined }: AttestedCredentialCardProps) {
  const [issued, setIssued] = React.useState<Credentials | null>(null);
  const [state, submit] = React.useActionState(mintAttestedCredentialsAction, IDLE);

  React.useEffect(() => {
    if (state.status === 'ok') setIssued(state.payload as Credentials);
  }, [state]);

  return (
    <>
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <BadgeCheck className="size-4 text-brand-emphasis" aria-hidden="true" />
            Credential for an attested caller
          </CardTitle>
          <CardDescription>
            {confined
              ? 'This key is confined, so only a credential minted here — carrying evidence the policy above accepts — will be admitted.'
              : 'This key is unconfined and its ordinary credential already works. Mint one of these for a caller that will still be admitted once you confine the key.'}
          </CardDescription>
        </CardHeader>

        <CardContent>
          <form action={submit} className="flex flex-col gap-4">
            <input type="hidden" name="accountId" value={accountId} />

            <div className="flex flex-col gap-2">
              <Label htmlFor="evidence-token">Evidence token</Label>
              <Input
                id="evidence-token"
                name="evidenceToken"
                spellCheck={false}
                autoComplete="off"
                className="font-mono"
                placeholder="the token the caller's environment issued it"
                aria-describedby="evidence-token-hint"
              />
              <p id="evidence-token-hint" className="text-muted-foreground text-sm">
                Opaque here — it is the evidence service below, not this console, that knows how to read it. A caller
                running in a confidential environment gets one from that environment.
              </p>
            </div>

            <div className="flex flex-col gap-2">
              <Label htmlFor="evidence-source">Evidence service</Label>
              <Input
                id="evidence-source"
                name="evidenceSource"
                spellCheck={false}
                autoComplete="off"
                className="font-mono"
                defaultValue={defaultEvidenceSource ?? ''}
                placeholder="https://…/evidence/{token}"
                aria-describedby="evidence-source-hint"
              />
              <p id="evidence-source-hint" className="text-muted-foreground text-sm">
                Where the data plane dereferences the token. <code className="font-mono">{'{token}'}</code> is
                substituted; without it the token is appended as a path segment.{' '}
                {defaultEvidenceSource
                  ? 'Pre-filled with this cloud’s service — change it for a caller that attests elsewhere.'
                  : 'This deployment names no default, so a caller that attests elsewhere needs this filled in.'}
              </p>
            </div>

            <FormMessage error={state.error} />
            <div>
              <SubmitButton size="sm" pendingLabel="Minting…">
                Mint credential
              </SubmitButton>
            </div>
          </form>
        </CardContent>
      </Card>

      <CredentialsPanel credentials={issued} onClose={() => setIssued(null)} />
    </>
  );
}
