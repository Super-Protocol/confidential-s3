import { IsUUID } from 'class-validator';

/**
 * Route parameters as one object, so handlers that also take a body stay within the
 * three-parameter limit this repository's lint configuration enforces — and get the
 * parameters validated on the way in rather than one `ParseUUIDPipe` at a time.
 */
export class ServiceAccountParams {
  @IsUUID()
  id: string;
}

export class GrantParams extends ServiceAccountParams {
  @IsUUID()
  bucketId: string;
}
