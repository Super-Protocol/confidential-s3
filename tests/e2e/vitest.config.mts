import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const rootDir = dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  root: rootDir,
  test: {
    name: '@confidential-s3/e2e',
    environment: 'node',
    globals: true,
    include: ['src/**/*.e2e.ts'],
    // Everything shares one gateway, one engine and one database; running files in
    // parallel would have them seeding over each other.
    fileParallelism: false,
    testTimeout: 60_000,
    hookTimeout: 60_000,
  },
});
