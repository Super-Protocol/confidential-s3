import { Module, ValidationPipe } from '@nestjs/common';
import { APP_GUARD, APP_PIPE } from '@nestjs/core';
import { AuthGuard } from './auth/auth.guard';
import { AuthModule } from './auth/auth.module';
import { RolesGuard } from './auth/roles.guard';
import { BackStoragesModule } from './back-storages/back-storages.module';
import { BootstrapModule } from './bootstrap/bootstrap.module';
import { BucketsModule } from './buckets/buckets.module';
import { AppConfigModule } from './config/config.module';
import { CryptoModule } from './crypto/crypto.module';
import { DbModule } from './db/db.module';
import { HealthController } from './health/health.controller';
import { ObjectsModule } from './objects/objects.module';
import { ServiceAccountsModule } from './service-accounts/service-accounts.module';
import { UsersModule } from './users/users.module';
import { WorkspacesModule } from './workspaces/workspaces.module';

/**
 * Control plane for Confidential S3 (ADR-001 §1): workspaces, users, back storages,
 * buckets, service accounts and policies, and the owner of the PostgreSQL schema.
 *
 * The guards are registered here rather than per controller so a new endpoint is
 * authenticated by default and has to opt out with `@Public()`.
 */
@Module({
  imports: [
    AppConfigModule,
    CryptoModule,
    DbModule,
    AuthModule,
    BootstrapModule,
    WorkspacesModule,
    UsersModule,
    BackStoragesModule,
    BucketsModule,
    ObjectsModule,
    ServiceAccountsModule,
  ],
  controllers: [HealthController],
  providers: [
    {
      provide: APP_PIPE,
      // `forbidNonWhitelisted` so a typo in a field name is an error rather than a
      // setting that silently did not apply.
      useValue: new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true, transform: true }),
    },
    { provide: APP_GUARD, useClass: AuthGuard },
    { provide: APP_GUARD, useClass: RolesGuard },
  ],
})
export class AppModule {}
