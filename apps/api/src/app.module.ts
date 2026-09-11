import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { HealthController } from './health/health.controller';

/**
 * Control plane for Confidential S3 (ADR-001 §1): workspaces, users, back storages,
 * buckets, service accounts and policies, and the owner of the PostgreSQL schema.
 *
 * Stage 1 is the shell — health only. Each of those resources arrives with its own
 * module and migrations.
 */
@Module({
  imports: [ConfigModule.forRoot({ isGlobal: true })],
  controllers: [HealthController],
})
export class AppModule {}
