import { Body, Controller, Delete, Get, HttpCode, HttpStatus, Param, ParseUUIDPipe, Post } from '@nestjs/common';
import { CurrentUser } from '../auth/current-user.decorator';
import type { Principal } from '../auth/principal';
import type { BucketView } from './bucket.view';
import { BucketsService } from './buckets.service';
import { CreateBucketDto } from './dto/bucket.dto';

/**
 * Open to both roles: a `user` creates buckets and picks from the backends an admin
 * registered (ADR-001 §7). There is no update — mode and backend are fixed at creation.
 */
@Controller('buckets')
export class BucketsController {
  constructor(private readonly buckets: BucketsService) {}

  @Get()
  list(@CurrentUser() principal: Principal): Promise<BucketView[]> {
    return this.buckets.list(principal);
  }

  @Get(':id')
  get(@CurrentUser() principal: Principal, @Param('id', ParseUUIDPipe) id: string): Promise<BucketView> {
    return this.buckets.get(principal, id);
  }

  @Post()
  create(@CurrentUser() principal: Principal, @Body() dto: CreateBucketDto): Promise<BucketView> {
    return this.buckets.create(principal, dto);
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  remove(@CurrentUser() principal: Principal, @Param('id', ParseUUIDPipe) id: string): Promise<void> {
    return this.buckets.remove(principal, id);
  }
}
