import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { BackStorage } from '../db/entities';
import { BackStoragesController } from './back-storages.controller';
import { BackStoragesService } from './back-storages.service';

@Module({
  imports: [TypeOrmModule.forFeature([BackStorage])],
  controllers: [BackStoragesController],
  providers: [BackStoragesService],
})
export class BackStoragesModule {}
