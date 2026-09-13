import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { BucketsModule } from '../buckets/buckets.module';
import { ServiceAccount, ServiceAccountGrant } from '../db/entities';
import { ConsoleCredentialsService } from './console-credentials.service';
import { ObjectsController } from './objects.controller';
import { ObjectsService } from './objects.service';

@Module({
  imports: [TypeOrmModule.forFeature([ServiceAccount, ServiceAccountGrant]), BucketsModule],
  controllers: [ObjectsController],
  providers: [ObjectsService, ConsoleCredentialsService],
})
export class ObjectsModule {}
