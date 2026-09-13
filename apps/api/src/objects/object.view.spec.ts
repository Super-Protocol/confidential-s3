import { normalizePrefix, relativeName } from './object.view';

describe('normalizePrefix', () => {
  it('treats the bucket root as the empty prefix', () => {
    expect(normalizePrefix(undefined)).toBe('');
    expect(normalizePrefix('')).toBe('');
    expect(normalizePrefix('/')).toBe('');
  });

  it('adds the trailing slash that makes a prefix name a folder', () => {
    expect(normalizePrefix('photos')).toBe('photos/');
    expect(normalizePrefix('photos/')).toBe('photos/');
    expect(normalizePrefix('photos/2026')).toBe('photos/2026/');
  });

  it('drops a leading slash, which a key never has', () => {
    expect(normalizePrefix('/photos/2026/')).toBe('photos/2026/');
  });
});

describe('relativeName', () => {
  it('shows a key relative to the folder being browsed', () => {
    expect(relativeName('photos/2026/a.jpg', 'photos/2026/')).toBe('a.jpg');
    expect(relativeName('a.jpg', '')).toBe('a.jpg');
  });

  it('names a folder without its trailing slash', () => {
    expect(relativeName('photos/2026/', 'photos/')).toBe('2026');
  });

  it('leaves a key that does not start with the prefix alone rather than mangling it', () => {
    expect(relativeName('other/a.jpg', 'photos/')).toBe('other/a.jpg');
  });
});
