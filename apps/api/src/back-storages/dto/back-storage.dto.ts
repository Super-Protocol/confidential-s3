import { IsBoolean, IsNotEmpty, IsOptional, IsString, IsUrl, MaxLength } from 'class-validator';

export class CreateBackStorageDto {
  @IsString()
  @IsNotEmpty()
  @MaxLength(120)
  name: string;

  /** The S3 endpoint. `require_tld: false` so an in-cluster hostname is accepted. */
  @IsUrl({ protocols: ['http', 'https'], require_protocol: true, require_tld: false })
  endpoint: string;

  @IsOptional()
  @IsString()
  @IsNotEmpty()
  region?: string;

  @IsOptional()
  @IsBoolean()
  forcePathStyle?: boolean;

  @IsString()
  @IsNotEmpty()
  accessKeyId: string;

  @IsString()
  @IsNotEmpty()
  secretAccessKey: string;
}

/**
 * Credentials are optional on update: sending neither leaves the stored pair untouched,
 * which is what lets the console offer an edit form it can never populate.
 */
export class UpdateBackStorageDto {
  @IsOptional()
  @IsString()
  @IsNotEmpty()
  @MaxLength(120)
  name?: string;

  @IsOptional()
  @IsUrl({ protocols: ['http', 'https'], require_protocol: true, require_tld: false })
  endpoint?: string;

  @IsOptional()
  @IsString()
  @IsNotEmpty()
  region?: string;

  @IsOptional()
  @IsBoolean()
  forcePathStyle?: boolean;

  @IsOptional()
  @IsString()
  @IsNotEmpty()
  accessKeyId?: string;

  @IsOptional()
  @IsString()
  @IsNotEmpty()
  secretAccessKey?: string;
}
