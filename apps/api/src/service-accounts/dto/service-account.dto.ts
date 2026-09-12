import { POLICY_ACTIONS, type PolicyAction } from '@confidential-s3/contracts';
import {
  ArrayNotEmpty,
  ArrayUnique,
  IsBoolean,
  IsIn,
  IsNotEmpty,
  IsOptional,
  IsString,
  MaxLength,
} from 'class-validator';

export class CreateServiceAccountDto {
  @IsString()
  @IsNotEmpty()
  @MaxLength(120)
  name: string;

  @IsOptional()
  @IsString()
  @MaxLength(500)
  description?: string;
}

export class UpdateServiceAccountDto {
  @IsOptional()
  @IsString()
  @IsNotEmpty()
  @MaxLength(120)
  name?: string;

  @IsOptional()
  @IsString()
  @MaxLength(500)
  description?: string;

  /** Disabling revokes every grant at once: the gateway's rule view skips disabled accounts. */
  @IsOptional()
  @IsBoolean()
  enabled?: boolean;
}

export class SetGrantDto {
  @ArrayNotEmpty()
  @ArrayUnique()
  @IsIn(POLICY_ACTIONS, { each: true })
  actions: PolicyAction[];
}
