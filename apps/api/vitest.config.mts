import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import swc from 'unplugin-swc';
import { defineConfig } from 'vitest/config';

const rootDir = dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  root: rootDir,
  // Nest reads constructor types from `emitDecoratorMetadata`, which esbuild does not
  // emit. SWC does, so DI works in tests exactly as it does in the built app.
  plugins: [swc.vite({ module: { type: 'es6' } })],
  test: {
    name: '@confidential-s3/api',
    environment: 'node',
    globals: true,
    include: ['src/**/*.spec.ts'],
  },
});
