import vectors from '../fixtures/access-key-vectors.json' with { type: 'json' };
import {
  type AccessKeyPayload,
  buildCredentials,
  decodeAccessKey,
  deriveSecretKey,
  encodeAccessKey,
} from './access-key';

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

describe('secret-key derivation', () => {
  for (const vector of vectors.secretKeys) {
    it(`matches the gateway: ${vector.name}`, () => {
      expect(deriveSecretKey(vector.accessKey, vector.salt)).toBe(vector.secretKey);
    });
  }

  for (const vector of vectors.secretKeyDerivation) {
    it(`matches the gateway (access_key.rs vectors): ${vector.name}`, () => {
      expect(deriveSecretKey(vector.accessKey, vector.salt)).toBe(vector.secretKey);
    });
  }

  it('binds the secret to the envelope: changing the evidence token changes the secret', () => {
    const salt = 'a-salt';
    const plain = buildCredentials({ saId: 'sa-1' }, salt);
    const attested = buildCredentials({ saId: 'sa-1', evidenceToken: 'evd_1' }, salt);

    expect(attested.accessKey).not.toBe(plain.accessKey);
    expect(attested.secretKey).not.toBe(plain.secretKey);
  });

  it('mints the pair the client signs with', () => {
    const { accessKey, secretKey } = buildCredentials({ saId: 'sa-9' }, 'salt-9');

    expect(decodeAccessKey(accessKey).saId).toBe('sa-9');
    expect(secretKey).toBe(deriveSecretKey(accessKey, 'salt-9'));
  });
});
