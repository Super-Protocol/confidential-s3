import vectors from '../fixtures/access-key-vectors.json' with { type: 'json' };
import { type AccessKeyPayload, decodeAccessKey, encodeAccessKey } from './access-key';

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
