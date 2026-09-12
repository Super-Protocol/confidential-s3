import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { BackStorage, Bucket, EncryptedObject } from '../db/entities';
import { BucketsController } from './buckets.controller';
import { BucketsService } from './buckets.service';

@Module({
  imports: [TypeOrmModule.forFeature([Bucket, BackStorage, EncryptedObject])],
  controllers: [BucketsController],
  providers: [BucketsService],
})
export class BucketsModule {}
