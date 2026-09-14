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

/** Generous: an attestation token is opaque and some are whole signed documents. */
const MAX_EVIDENCE_TOKEN_LENGTH = 8192;
const MAX_EVIDENCE_SOURCE_LENGTH = 2048;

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

/**
 * Mint a credential for an attested caller (ADR-001 §2).
 *
 * The evidence token rides inside the access key and the secret is derived from that
 * access key, so the pair has to be minted together — which is why this is a request to
 * the control plane rather than something a caller can assemble from a credential it
 * already holds.
 */
export class MintAttestedCredentialsDto {
  /** Opaque to this service: only the caller's evidence service knows how to read it. */
  @IsString()
  @IsNotEmpty()
  @MaxLength(MAX_EVIDENCE_TOKEN_LENGTH)
  evidenceToken: string;

  /**
   * URL the gateway dereferences the token against, optionally containing `{token}`.
   * Omitted, the envelope carries none and the gateway falls back to its configured
   * default — which a deployment may not have, so the console fills this in.
   */
  @IsOptional()
  @IsString()
  @IsNotEmpty()
  @MaxLength(MAX_EVIDENCE_SOURCE_LENGTH)
  evidenceSource?: string;
}

export class SetGrantDto {
  @ArrayNotEmpty()
  @ArrayUnique()
  @IsIn(POLICY_ACTIONS, { each: true })
  actions: PolicyAction[];
}
