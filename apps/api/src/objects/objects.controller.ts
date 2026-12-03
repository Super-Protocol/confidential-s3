import {
  BadRequestException,
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  Post,
  Put,
  Query,
  Req,
  Res,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { CurrentUser } from '../auth/current-user.decorator';
import type { Principal } from '../auth/principal';
import { contentDisposition } from './content-disposition';
import {
  BucketObjectsParams,
  DeleteObjectsDto,
  ListObjectsQuery,
  ObjectLockQuery,
  PutLegalHoldDto,
  PutRetentionDto,
} from './dto/objects.dto';
import type { ObjectListView, ObjectLockResponse } from './object.view';
import { ObjectsService } from './objects.service';

/** S3 caps a key at 1024 bytes; anything longer is a client bug, not a long name. */
const MAX_KEY_LENGTH = 1024;

/**
 * The file browser's data path. Open to both roles and scoped to the caller's workspace,
 * the same as the buckets it reads.
 *
 * Keys arrive as a query parameter rather than in the path: a key may contain slashes,
 * dots and percent signs, and `/objects/a/../b` is a routing question no S3 key should
 * be asked to survive.
 */
@Controller('buckets/:bucketId/objects')
export class ObjectsController {
  constructor(private readonly objects: ObjectsService) {}

  @Get()
  list(
    @CurrentUser() principal: Principal,
    @Param() params: BucketObjectsParams,
    @Query() query: ListObjectsQuery,
  ): Promise<ObjectListView> {
    return this.objects.list(principal, params.bucketId, query);
  }

  /**
   * Upload. The body is the object's bytes and is streamed straight through — nothing
   * here buffers a file, and `Content-Type: application/octet-stream` is what keeps the
   * global body parser from reading the stream before this handler sees it.
   *
   * The caller and the key come off the request rather than through their own decorators
   * so that the streaming handlers stay within this repository's parameter limit.
   */
  @Put()
  @HttpCode(HttpStatus.NO_CONTENT)
  async upload(@Param() params: BucketObjectsParams, @Req() request: Request): Promise<void> {
    await this.objects.put(callerOf(request), params.bucketId, {
      key: keyOf(request),
      body: request,
      contentType: request.headers['content-type'],
    });
  }

  @Get('download')
  async download(
    @Param() params: BucketObjectsParams,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const key = keyOf(request);
    const object = await this.objects.get(callerOf(request), params.bucketId, key);

    response.setHeader('Content-Type', object.contentType);
    if (object.contentLength !== null) response.setHeader('Content-Length', object.contentLength);
    if (object.etag) response.setHeader('ETag', object.etag);
    // The console links straight at this route, so the browser has to be told to save
    // rather than render — an HTML object from a tenant's bucket must never run here.
    response.setHeader('Content-Disposition', contentDisposition(key));

    // A stream that fails after the headers are out cannot be turned into an error
    // response, and an unhandled `error` on a Readable takes the process down with it.
    // Ending the response is all that is left; the client sees a truncated body.
    object.body.on('error', () => response.destroy());
    object.body.pipe(response);
  }

  @Post('delete')
  @HttpCode(HttpStatus.OK)
  remove(
    @CurrentUser() principal: Principal,
    @Param() params: BucketObjectsParams,
    @Body() dto: DeleteObjectsDto,
  ): Promise<{ deleted: string[]; errors: { key: string; message: string }[] }> {
    return this.objects.remove(principal, params.bucketId, {
      keys: dto.keys,
      bypassGovernance: dto.bypassGovernance === true,
    });
  }

  /**
   * One object's Object Lock, read back through the data plane (ADR-002 §2).
   *
   * Null means the object carries no lock record, which is also what a bucket without
   * Object Lock answers. The listing already carries the same state for a whole page;
   * this route is the single-object confirmation — "set the lock, then verify" — so the
   * answer is the gateway's rather than a row the control plane read.
   */
  @Get('lock')
  async lock(
    @CurrentUser() principal: Principal,
    @Param() params: BucketObjectsParams,
    @Query() query: ObjectLockQuery,
  ): Promise<ObjectLockResponse> {
    return { lock: await this.objects.lockOf(principal, params.bucketId, query.key) };
  }

  /**
   * Set, extend or remove a retention. Omitting both `mode` and `retainUntil` is the
   * removal; one without the other is not a retention and is refused here rather than
   * being turned into a request the data plane has to reject.
   */
  @Put('retention')
  async retention(
    @CurrentUser() principal: Principal,
    @Param() params: BucketObjectsParams,
    @Body() dto: PutRetentionDto,
  ): Promise<ObjectLockResponse> {
    if ((dto.mode === undefined) !== (dto.retainUntil === undefined)) {
      throw new BadRequestException('mode and retainUntil must be set together, or both omitted to remove a retention');
    }

    const retention =
      dto.mode !== undefined && dto.retainUntil !== undefined
        ? { mode: dto.mode, retainUntil: new Date(dto.retainUntil) }
        : null;

    return {
      lock: await this.objects.setRetention(principal, params.bucketId, {
        key: dto.key,
        bypassGovernance: dto.bypassGovernance,
        retention,
      }),
    };
  }

  @Put('legal-hold')
  async legalHold(
    @CurrentUser() principal: Principal,
    @Param() params: BucketObjectsParams,
    @Body() dto: PutLegalHoldDto,
  ): Promise<ObjectLockResponse> {
    return { lock: await this.objects.setLegalHold(principal, params.bucketId, { key: dto.key, status: dto.status }) };
  }
}

/** The authenticated caller. `AuthGuard` runs before every handler in this controller. */
function callerOf(request: Request): Principal {
  const { principal } = request;
  if (!principal) {
    throw new Error('the objects controller is not reachable without authentication');
  }
  return principal;
}

/** `?key=` — validated here because these handlers take no DTO to validate it for them. */
function keyOf(request: Request): string {
  const key = request.query.key;
  if (typeof key !== 'string' || key.length === 0 || key.length > MAX_KEY_LENGTH) {
    throw new BadRequestException(`key must be a string of 1 to ${MAX_KEY_LENGTH} characters`);
  }
  return key;
}
