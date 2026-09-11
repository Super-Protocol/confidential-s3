import { Badge } from '@confidential-router/ui/components/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@confidential-router/ui/components/card';

/**
 * The three bucket modes of ADR-001 §3. A bucket's mode is fixed at creation, and it is
 * the single choice that decides where the bytes live and who can read them — so the
 * console leads with it rather than burying it in a form.
 */
export const BUCKET_MODES = [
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
    id: 'external-encrypted',
    name: 'External, encrypted',
    tone: 'brand',
    summary: 'Envelope-encrypted before it leaves. The backend sees ciphertext and opaque object names.',
  },
] as const;

export type BucketMode = (typeof BUCKET_MODES)[number]['id'];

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
          <CardContent />
        </Card>
      ))}
    </div>
  );
}
