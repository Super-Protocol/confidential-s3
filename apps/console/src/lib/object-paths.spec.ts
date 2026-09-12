import { folderHref, keyForUpload, normalizePrefix, parentPrefix, prefixCrumbs } from './object-paths';

describe('normalizePrefix', () => {
  it('maps every spelling of the root to the empty prefix', () => {
    expect(normalizePrefix(null)).toBe('');
    expect(normalizePrefix('')).toBe('');
    expect(normalizePrefix('/')).toBe('');
  });

  it('ends a folder prefix with a slash', () => {
    expect(normalizePrefix('photos')).toBe('photos/');
    expect(normalizePrefix('/photos/2026')).toBe('photos/2026/');
  });
});

describe('parentPrefix', () => {
  it('climbs one level and stops at the root', () => {
    expect(parentPrefix('photos/2026/')).toBe('photos/');
    expect(parentPrefix('photos/')).toBe('');
    expect(parentPrefix('')).toBeNull();
  });
});

describe('prefixCrumbs', () => {
  it('is empty at the root', () => {
    expect(prefixCrumbs('')).toEqual([]);
  });

  it('names each segment with the prefix that reaches it', () => {
    expect(prefixCrumbs('photos/2026/summer/')).toEqual([
      { name: 'photos', prefix: 'photos/' },
      { name: '2026', prefix: 'photos/2026/' },
      { name: 'summer', prefix: 'photos/2026/summer/' },
    ]);
  });
});

describe('keyForUpload', () => {
  it('puts the file in the folder being browsed', () => {
    expect(keyForUpload('photos/2026/', 'a.jpg')).toBe('photos/2026/a.jpg');
    expect(keyForUpload('', 'a.jpg')).toBe('a.jpg');
  });

  it('cannot be walked out of that folder', () => {
    expect(keyForUpload('photos/', '../../etc/passwd')).toBe('photos/passwd');
    expect(keyForUpload('photos/', 'nested\\windows\\a.jpg')).toBe('photos/a.jpg');
  });
});

describe('folderHref', () => {
  it('encodes a prefix that would otherwise break the query string', () => {
    expect(folderHref('b1', { prefix: 'a b/&c/', name: 'c' })).toBe('/buckets/b1?prefix=a%20b%2F%26c%2F');
  });
});
