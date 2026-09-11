import { join } from 'node:path';
import { DataSource, type DataSourceOptions } from 'typeorm';
import * as entities from './entities';

/**
 * Migration files are plain CommonJS in `src/migrations` and are copied, not compiled,
 * so the same glob works from `src` under vitest and from `dist` in the built image.
 */
export function migrationsGlob(baseDir: string = __dirname): string {
  return join(baseDir, '..', 'migrations', '*.js');
}

export function dataSourceOptions(databaseUrl: string): DataSourceOptions {
  return {
    type: 'postgres',
    url: databaseUrl,
    entities: Object.values(entities).filter((value) => typeof value === 'function'),
    migrations: [migrationsGlob()],
    // Never: the schema is a cross-component contract with the gateway, so it changes
    // through a reviewed migration or not at all.
    synchronize: false,
  };
}

/**
 * The DataSource the TypeORM CLI picks up (`pnpm --filter @confidential-s3/api migration:*`).
 * The running application builds its own from validated config instead.
 */
export default new DataSource(dataSourceOptions(process.env.DATABASE_URL ?? ''));
