import { BadRequestException } from '@nestjs/common';
import { assertEvidenceSource } from './evidence-source';

describe('assertEvidenceSource', () => {
  it.each([
    'https://evidence.example/v1/attestation/{token}',
    'http://127.0.0.1:8080/evidence/',
    'https://evidence.example/v1?token={token}',
  ])('accepts %s', (source) => {
    expect(() => assertEvidenceSource(source)).not.toThrow();
  });

  it('accepts a template whose host carries the placeholder', () => {
    // Nothing forbids it, and the probe substitution is what makes it parseable at all —
    // `new URL` reads `{token}` in a host as an invalid authority.
    expect(() => assertEvidenceSource('https://{token}.evidence.example/doc')).not.toThrow();
  });

  it.each(['evidence.example/v1/{token}', '/v1/evidence/{token}', 'not a url'])(
    'rejects %s, which has no scheme',
    (source) => {
      expect(() => assertEvidenceSource(source)).toThrow(BadRequestException);
    },
  );

  it('rejects a scheme the gateway cannot fetch', () => {
    // The gateway speaks HTTP and nothing else, so `file:` would be a credential that
    // can only ever be denied — and a shape worth refusing before SUP-127 ever sees it.
    expect(() => assertEvidenceSource('file:///etc/passwd')).toThrow(/http or https/);
  });
});
