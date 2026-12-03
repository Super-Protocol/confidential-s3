import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { BackStorage, Bucket, EncryptedObject, ObjectLockRule } from '../db/entities';
import { BucketsController } from './buckets.controller';
import { BucketsService } from './buckets.service';

@Module({
  imports: [TypeOrmModule.forFeature([Bucket, BackStorage, EncryptedObject, ObjectLockRule])],
  controllers: [BucketsController],
  providers: [BucketsService],
  // The objects module resolves a bucket in the caller's workspace before it touches
  // the data plane, and uses this service to do it.
  exports: [BucketsService],
})
export class BucketsModule {}
