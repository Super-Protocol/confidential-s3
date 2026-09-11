import vectors from '../fixtures/access-key-vectors.json' with { type: 'json' };
import { type AccessKeyPayload, decodeAccessKey, deriveSecretKey, encodeAccessKey } from './access-key';

describe('access-key envelope', () => {
  for (const vector of vectors.roundTrip) {
    it(`round-trips: ${vector.name}`, () => {
      expect(encodeAccessKey(vector.payload as AccessKeyPayload)).toBe(vector.accessKey);
      expect(decodeAccessKey(vector.accessKey)).toEqual(vector.payload);
    });
  }

  for (const vector of vectors.decodeOnly) {
    it(`decodes: ${vector.name}`, () => {
      expect(decodeAccessKey(vector.accessKey)).toEqual(vector.payload);
    });
  }

  for (const vector of vectors.invalid) {
    it(`rejects: ${vector.name}`, () => {
      expect(() => decodeAccessKey(vector.accessKey)).toThrow();
    });
  }

  it('keeps an evidence token out of the payload when the envelope carries none', () => {
    expect(decodeAccessKey(encodeAccessKey({ saId: 'sa-1' }))).not.toHaveProperty('evidenceToken');
  });
});

describe('secret key derivation', () => {
  for (const vector of vectors.secretKeyDerivation) {
    it(`matches the gateway: ${vector.name}`, () => {
      expect(deriveSecretKey(vector.accessKey, vector.salt)).toBe(vector.secretKey);
    });
  }

  it('binds the secret to the whole credential, evidence token included', () => {
    // Otherwise a caller could paste someone else's attestation into its own access key
    // and keep signing with the secret it already has.
    const salt = 'per-service-account-salt';
    const plain = deriveSecretKey(encodeAccessKey({ saId: 'sa-1' }), salt);
    const attested = deriveSecretKey(encodeAccessKey({ saId: 'sa-1', evidenceToken: 'evd_x' }), salt);
    expect(attested).not.toBe(plain);
  });
});
