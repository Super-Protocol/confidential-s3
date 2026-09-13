import { Badge } from '@confidential-router/ui/components/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@confidential-router/ui/components/card';
import { CodeBlock } from '@confidential-router/ui/components/code-block';
import { ShieldCheck } from 'lucide-react';
import type { Confinement } from '../../lib/types';

/**
 * Caller confinement, as far as this stage goes.
 *
 * The editor — paste a digest for simple mode, write Rego for advanced — belongs to the
 * gatekeeper stage (ADR-001 §8, SUP-123), which is also where the gateway learns to
 * dereference an evidence token. Until then the console reads the policy the API already
 * serves and says what it means, so the screen the editor lands in already exists and
 * the state it edits is already on it.
 *
 * `null` is the documented default and is not a gap: an unconfined service account is an
 * ordinary S3 credential, which is what most of them should be.
 */
export function ConfinementCard({ confinement }: { confinement: Confinement | null }) {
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
            : 'Only a caller whose attestation evidence satisfies this policy is admitted. A failure to fetch the evidence is a denial.'}
        </CardDescription>
      </CardHeader>
      {confinement === null ? (
        <CardContent>
          <p className="text-muted-foreground text-sm">
            Confining a key to attested callers arrives with the embedded gatekeeper. It binds to the key rather than to
            the bucket, so two keys on one bucket can differ.
          </p>
        </CardContent>
      ) : (
        <CardContent>
          <CodeBlock
            title={confinement.mode === 'simple' ? 'conditions' : 'rego'}
            code={
              confinement.mode === 'simple' ? JSON.stringify(confinement.conditions, null, 2) : (confinement.rego ?? '')
            }
          />
        </CardContent>
      )}
    </Card>
  );
}
