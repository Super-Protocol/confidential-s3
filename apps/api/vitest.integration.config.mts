import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import swc from 'unplugin-swc';
import { defineConfig } from 'vitest/config';

const rootDir = dirname(fileURLToPath(import.meta.url));

/**
 * The integration suite: a real Nest application against a real PostgreSQL, because
 * what this service mostly does is own a schema — CHECK constraints, the cascade
 * behaviour and the views the gateway reads are the behaviour under test, and none of
 * them exist in a mock.
 *
 * Separate from `vitest.config.mts` so `pnpm test` stays runnable without a database.
 * Point `TEST_DATABASE_URL` at a throwaway one: the suite truncates between tests.
 */
export default defineConfig({
  root: rootDir,
  plugins: [swc.vite({ module: { type: 'es6' } })],
  test: {
    name: '@confidential-s3/api:integration',
    environment: 'node',
    globals: true,
    include: ['test/**/*.spec.ts'],
    // Every file shares one database, so they run one at a time.
    fileParallelism: false,
    hookTimeout: 60_000,
    testTimeout: 30_000,
  },
});
