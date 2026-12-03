import { ConfigError, loadConfig, parseMasterKey } from './env';

const KEY_HEX = 'a'.repeat(64);

function env(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    DATABASE_URL: 'postgres://localhost/db',
    MASTER_KEY: KEY_HEX,
    BOOTSTRAP_ADMIN_EMAIL: 'Admin@Example.com',
    BOOTSTRAP_TOKEN: 'token',
    ...overrides,
  };
}

describe('parseMasterKey', () => {
  it('accepts 32 bytes as hex or base64', () => {
    const fromHex = parseMasterKey(KEY_HEX);
    const fromBase64 = parseMasterKey(fromHex.toString('base64'));

    expect(fromHex.length).toBe(32);
    expect(fromBase64.equals(fromHex)).toBe(true);
  });

  it('accepts base64url, which is what a URL-safe generator emits', () => {
    const raw = Buffer.from('/'.repeat(32));

    expect(parseMasterKey(raw.toString('base64url')).equals(raw)).toBe(true);
  });

  it('rejects a key that is the wrong length', () => {
    // Node's base64 decoder ignores trailing garbage instead of failing, so a short key
    // would otherwise decode quietly and weaken every secret in the database.
    expect(() => parseMasterKey('a'.repeat(32))).toThrow(ConfigError);
    expect(() => parseMasterKey(Buffer.alloc(16).toString('base64'))).toThrow(/32 bytes/);
    expect(() => parseMasterKey('not a key at all')).toThrow(ConfigError);
  });
});

describe('loadConfig', () => {
  it('reads the deployment configuration and normalizes the admin address', () => {
    const config = loadConfig(env());

    expect(config.bootstrap.adminEmail).toBe('admin@example.com');
    expect(config.masterKey.length).toBe(32);
    expect(config.runMigrations).toBe(true);
    expect(config.port).toBe(3000);
  });

  it('refuses to start without the values that have no safe default', () => {
    for (const key of ['DATABASE_URL', 'MASTER_KEY', 'BOOTSTRAP_ADMIN_EMAIL', 'BOOTSTRAP_TOKEN']) {
      expect(() => loadConfig(env({ [key]: undefined }))).toThrow(new RegExp(`${key} is required`));
    }
    expect(() => loadConfig(env({ BOOTSTRAP_ADMIN_EMAIL: 'not-an-email' }))).toThrow(/must be an email/);
  });

  it('rejects nonsense in the optional values rather than falling back to a default', () => {
    expect(() => loadConfig(env({ PORT: 'eighty' }))).toThrow(/PORT must be a positive integer/);
    expect(() => loadConfig(env({ PORT: '0' }))).toThrow(/positive integer/);
    expect(() => loadConfig(env({ DB_RUN_MIGRATIONS: 'yes' }))).toThrow(/must be true or false/);
  });

  it('accepts the switches the chart actually sets', () => {
    expect(loadConfig(env({ DB_RUN_MIGRATIONS: 'false' })).runMigrations).toBe(false);
    expect(loadConfig(env({ DB_RUN_MIGRATIONS: '0' })).runMigrations).toBe(false);
    expect(loadConfig(env({ BOOTSTRAP_WORKSPACE_NAME: '  Acme  ' })).bootstrap.workspaceName).toBe('Acme');
  });

  it('mirrors the gateway cache TTL, including the zero the e2e suites run it with', () => {
    // The control plane's copy of the gateway's `cache_ttl_seconds`: how long a write
    // made here can still be invisible to the data plane. Zero is a real setting and not
    // a mistake, which is why it is not validated as a positive integer.
    expect(loadConfig(env()).s3.cacheTtlSeconds).toBe(5);
    expect(loadConfig(env({ GATEWAY_CACHE_TTL_SECONDS: '30' })).s3.cacheTtlSeconds).toBe(30);
    expect(loadConfig(env({ GATEWAY_CACHE_TTL_SECONDS: '0' })).s3.cacheTtlSeconds).toBe(0);
    expect(() => loadConfig(env({ GATEWAY_CACHE_TTL_SECONDS: '-1' }))).toThrow(/non-negative integer/);
    expect(() => loadConfig(env({ GATEWAY_CACHE_TTL_SECONDS: 'five' }))).toThrow(/non-negative integer/);
  });
});
