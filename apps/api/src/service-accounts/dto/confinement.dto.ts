import type { PolicyConditions } from '@confidential-s3/contracts';
import { IsIn, IsNotEmpty, IsObject, IsOptional, IsString, MaxLength } from 'class-validator';
import { CONFINEMENT_MODES, type ConfinementMode } from '../../db/entities';

/** 64 KiB of Rego is far past anything a confinement policy needs, and bounds the column. */
const MAX_REGO_LENGTH = 65536;

/**
 * Set confinement for a service account (ADR-001 §8). Exactly one of `conditions` and
 * `rego` is expected, matching `mode`; the service checks that, because "required unless
 * another field has a particular value" is not something the decorators express.
 */
export class SetConfinementDto {
  @IsIn(CONFINEMENT_MODES)
  mode: ConfinementMode;

  /** Simple mode. Validated against `contracts/policy/conditions.schema.json`. */
  @IsOptional()
  @IsObject()
  conditions?: PolicyConditions;

  /** Advanced mode: the tenant's own Rego, ANDed with the built-in model by the gateway. */
  @IsOptional()
  @IsString()
  @IsNotEmpty()
  @MaxLength(MAX_REGO_LENGTH)
  rego?: string;
}
