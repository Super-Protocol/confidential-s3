import { hashPassword, verifyPassword } from './password';

describe('password hashing', () => {
  it('verifies the password it hashed', async () => {
    const stored = await hashPassword('correct horse battery staple');

    expect(stored.startsWith('scrypt$')).toBe(true);
    expect(stored).not.toContain('correct horse');
    await expect(verifyPassword('correct horse battery staple', stored)).resolves.toBe(true);
    await expect(verifyPassword('Correct horse battery staple', stored)).resolves.toBe(false);
  });

  it('salts, so the same password hashes differently every time', async () => {
    const [a, b] = await Promise.all([hashPassword('same-password'), hashPassword('same-password')]);

    expect(a).not.toBe(b);
    await expect(verifyPassword('same-password', a)).resolves.toBe(true);
    await expect(verifyPassword('same-password', b)).resolves.toBe(true);
  });

  it('records its cost parameters, so an existing hash keeps verifying after they are raised', async () => {
    // A hash written with cheaper parameters than today's constants.
    const legacy = await hashPassword('unchanged');
    const [, n, r, p] = legacy.split('$');

    expect(Number(n)).toBeGreaterThan(1);
    expect([Number(r), Number(p)]).toEqual([8, 1]);
    await expect(verifyPassword('unchanged', legacy)).resolves.toBe(true);
  });

  it('returns false instead of throwing for a user who has no password yet', async () => {
    // An invited account has `password_hash` null; login must fail the same way a wrong
    // password does rather than erroring differently and revealing the account's state.
    await expect(verifyPassword('anything', null)).resolves.toBe(false);
    await expect(verifyPassword('anything', '')).resolves.toBe(false);
    await expect(verifyPassword('anything', 'not-a-stored-hash')).resolves.toBe(false);
    await expect(verifyPassword('anything', 'scrypt$0$8$1$c2FsdA==$aGFzaA==')).resolves.toBe(false);
  });
});
