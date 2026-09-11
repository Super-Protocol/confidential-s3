import { slugify } from './slug';

describe('slugify', () => {
  it('makes a URL-safe handle out of a workspace name', () => {
    expect(slugify('Acme Corp')).toBe('acme-corp');
    expect(slugify('  Trailing / punctuation!  ')).toBe('trailing-punctuation');
    expect(slugify('Ünïcodé Naïve')).toBe('unicode-naive');
  });

  it('falls back rather than producing an empty handle', () => {
    // The slug is uniquely indexed; an empty one would collide with the next empty one.
    expect(slugify('')).toBe('workspace');
    expect(slugify('!!!')).toBe('workspace');
  });

  it('bounds the length', () => {
    expect(slugify('x'.repeat(200)).length).toBe(60);
  });
});
