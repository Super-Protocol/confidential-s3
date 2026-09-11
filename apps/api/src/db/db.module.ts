import { Logger, Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { APP_CONFIG, type AppConfig } from '../config/env';
import { dataSourceOptions } from './data-source';

@Module({
  imports: [
    TypeOrmModule.forRootAsync({
      inject: [APP_CONFIG],
      useFactory: (config: AppConfig) => {
        // Migrations run on boot by default: the marketplace listing deploys a chart, not
        // an operator with a shell, so there is nowhere else for them to run. The switch
        // exists for the case of several replicas, where one should own the schema.
        if (!config.runMigrations) {
          Logger.warn('DB_RUN_MIGRATIONS=false — the schema must already be up to date', 'Db');
        }
        return { ...dataSourceOptions(config.databaseUrl), migrationsRun: config.runMigrations };
      },
    }),
  ],
})
export class DbModule {}
