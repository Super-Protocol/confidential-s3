import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { Bucket, ConfinementPolicy, ServiceAccount, ServiceAccountGrant } from '../db/entities';
import { ConditionsValidator } from './conditions.validator';
import { ConfinementService } from './confinement.service';
import { GrantsService } from './grants.service';
import { ServiceAccountsController } from './service-accounts.controller';
import { ServiceAccountsService } from './service-accounts.service';

@Module({
  imports: [TypeOrmModule.forFeature([ServiceAccount, ServiceAccountGrant, ConfinementPolicy, Bucket])],
  controllers: [ServiceAccountsController],
  providers: [ServiceAccountsService, GrantsService, ConfinementService, ConditionsValidator],
})
export class ServiceAccountsModule {}
