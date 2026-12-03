import { Body, Controller, Delete, Get, HttpCode, HttpStatus, Param, ParseUUIDPipe, Patch, Post } from '@nestjs/common';
import { CurrentUser } from '../auth/current-user.decorator';
import type { Principal } from '../auth/principal';
import type { BucketView } from './bucket.view';
import { BucketsService } from './buckets.service';
import { CreateBucketDto, UpdateBucketObjectLockDto } from './dto/bucket.dto';

/**
 * Open to both roles: a `user` creates buckets and picks from the backends an admin
 * registered (ADR-001 §7).
 *
 * There is no general update: mode and backend are fixed at creation, and so is Object
 * Lock itself (ADR-002 §10). The one thing a bucket accepts afterwards is a change to its
 * default retention rule, and a *raise* of its retention ceiling — `PATCH :id/object-lock`.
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

  /**
   * The default retention rule, and the retention ceiling — upward only (ADR-002 §6.1).
   *
   * Lowering the ceiling is refused by the service rather than hidden by the console: it
   * would be a way to shorten locks already in force, which is the one thing a ceiling
   * exists to prevent.
   */
  @Patch(':id/object-lock')
  updateObjectLock(
    @CurrentUser() principal: Principal,
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: UpdateBucketObjectLockDto,
  ): Promise<BucketView> {
    return this.buckets.updateObjectLock(principal, id, dto);
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  remove(@CurrentUser() principal: Principal, @Param('id', ParseUUIDPipe) id: string): Promise<void> {
    return this.buckets.remove(principal, id);
  }
}
