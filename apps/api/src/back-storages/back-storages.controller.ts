import { Body, Controller, Delete, Get, HttpCode, HttpStatus, Param, ParseUUIDPipe, Patch, Post } from '@nestjs/common';
import { CurrentUser } from '../auth/current-user.decorator';
import type { Principal } from '../auth/principal';
import { Roles } from '../auth/roles.guard';
import type { BackStorageView } from './back-storage.view';
import { BackStoragesService } from './back-storages.service';
import { CreateBackStorageDto, UpdateBackStorageDto } from './dto/back-storage.dto';

/**
 * Registration is admin-only; listing is not. A `user` has to see the registered
 * backends to pick one when creating a bucket (ADR-001 §7), and the list carries no
 * credentials to protect.
 */
@Controller('back-storages')
export class BackStoragesController {
  constructor(private readonly storages: BackStoragesService) {}

  @Get()
  list(@CurrentUser() principal: Principal): Promise<BackStorageView[]> {
    return this.storages.list(principal);
  }

  @Get(':id')
  get(@CurrentUser() principal: Principal, @Param('id', ParseUUIDPipe) id: string): Promise<BackStorageView> {
    return this.storages.get(principal, id);
  }

  @Post()
  @Roles('admin')
  create(@CurrentUser() principal: Principal, @Body() dto: CreateBackStorageDto): Promise<BackStorageView> {
    return this.storages.create(principal, dto);
  }

  @Patch(':id')
  @Roles('admin')
  update(
    @CurrentUser() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: UpdateBackStorageDto,
  ): Promise<BackStorageView> {
    return this.storages.update(principal, id, dto);
  }

  @Delete(':id')
  @Roles('admin')
  @HttpCode(HttpStatus.NO_CONTENT)
  remove(@CurrentUser() principal: Principal, @Param('id', ParseUUIDPipe) id: string): Promise<void> {
    return this.storages.remove(principal, id);
  }
}
