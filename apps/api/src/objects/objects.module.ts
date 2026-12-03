import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { BucketsModule } from '../buckets/buckets.module';
import { ServiceAccount, ServiceAccountGrant } from '../db/entities';
import { ConsoleCredentialsService } from './console-credentials.service';
import { ObjectLockStore } from './object-lock.store';
import { ObjectsController } from './objects.controller';
import { ObjectsService } from './objects.service';
import { S3GatewayService } from './s3-gateway.service';

@Module({
  imports: [TypeOrmModule.forFeature([ServiceAccount, ServiceAccountGrant]), BucketsModule],
  controllers: [ObjectsController],
  providers: [ObjectsService, ConsoleCredentialsService, ObjectLockStore, S3GatewayService],
})
export class ObjectsModule {}
