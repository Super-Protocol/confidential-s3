import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const rootDir = dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  root: rootDir,
  test: {
    name: '@confidential-s3/contracts',
    environment: 'node',
    globals: true,
    include: ['src/**/*.spec.ts'],
  },
});
