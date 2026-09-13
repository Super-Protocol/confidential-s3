import { Badge } from '@confidential-router/ui/components/badge';
import { Card, CardDescription, CardHeader, CardTitle } from '@confidential-router/ui/components/card';
import type { BucketMode } from '../../lib/types';

/**
 * The three bucket modes of ADR-001 §3. A bucket's mode is fixed at creation and decides
 * where the bytes live and who can read them, so the console leads with it rather than
 * burying it in a form.
 */
export type BucketModeInfo = {
  id: BucketMode;
  name: string;
  tone: 'success' | 'warning' | 'brand';
  summary: string;
};

export const BUCKET_MODES: readonly BucketModeInfo[] = [
  {
    id: 'internal',
    name: 'Internal',
    tone: 'success',
    summary: 'Bytes stay in the confidential environment. No backend to register.',
  },
  {
    id: 'external',
    name: 'External',
    tone: 'warning',
    summary: 'Proxied as-is to a registered backend. The backend owner sees plaintext.',
  },
  {
    id: 'external_encrypted',
    name: 'External, encrypted',
    tone: 'brand',
    summary: 'Envelope-encrypted before it leaves. The backend sees ciphertext and opaque object names.',
  },
];

export function bucketModeInfo(mode: BucketMode): BucketModeInfo {
  const found = BUCKET_MODES.find((candidate) => candidate.id === mode);
  // A mode the console does not know about is a deployment newer than this build; say
  // the raw value rather than rendering an empty cell.
  return found ?? { id: mode, name: mode, tone: 'warning', summary: '' };
}

/** Whether a mode needs a registered backend picked alongside it. */
export function needsBackend(mode: BucketMode): boolean {
  return mode !== 'internal';
}

export function BucketModeBadge({ mode }: { mode: BucketMode }) {
  const info = bucketModeInfo(mode);
  return <Badge variant={info.tone}>{info.name}</Badge>;
}

/** The three modes side by side, as an explainer above the create form. */
export function BucketModes() {
  return (
    <div className="grid gap-4 sm:grid-cols-3">
      {BUCKET_MODES.map((mode) => (
        <Card key={mode.id}>
          <CardHeader>
            <CardTitle className="flex items-center justify-between gap-2">
              {mode.name}
              <Badge variant={mode.tone}>{mode.id}</Badge>
            </CardTitle>
            <CardDescription>{mode.summary}</CardDescription>
          </CardHeader>
        </Card>
      ))}
    </div>
  );
}
