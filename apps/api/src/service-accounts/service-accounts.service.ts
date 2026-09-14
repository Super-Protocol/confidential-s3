import { randomBytes } from 'node:crypto';
import { buildCredentials } from '@confidential-s3/contracts';
import {
  BadRequestException,
  ConflictException,
  Injectable,
  InternalServerErrorException,
  NotFoundException,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { QueryFailedError, Repository } from 'typeorm';
import type { Principal } from '../auth/principal';
import { ServiceAccount } from '../db/entities';
import type {
  CreateServiceAccountDto,
  MintAttestedCredentialsDto,
  UpdateServiceAccountDto,
} from './dto/service-account.dto';
import { assertEvidenceSource } from './evidence-source';
import { type CredentialsView, type ServiceAccountView, toServiceAccountView } from './service-account.view';

const UNIQUE_VIOLATION = '23505';
const SALT_BYTES = 32;

/** What an attested envelope carries beyond the service-account id. */
type Evidence = { evidenceToken: string; evidenceSource?: string };

@Injectable()
export class ServiceAccountsService {
  constructor(@InjectRepository(ServiceAccount) private readonly accounts: Repository<ServiceAccount>) {}

  async list(principal: Principal): Promise<ServiceAccountView[]> {
    const accounts = await this.accounts.find({
      // `system: false` throughout this service: the console's own credential is a
      // service account in the database and nowhere else, so a user can neither see it
      // in the list nor rotate, disable or delete it by id.
      where: { workspaceId: principal.workspaceId, system: false },
      relations: { grants: true, confinement: true },
      order: { name: 'ASC' },
    });
    return accounts.map(toServiceAccountView);
  }

  async get(principal: Principal, id: string): Promise<ServiceAccountView> {
    return toServiceAccountView(await this.require(principal, id));
  }

  /**
   * Create the account and hand back its credentials. The secret is derived from the
   * salt, not stored (ADR-001 §2), so this response is the only time it exists outside
   * the caller's hands — the console has to treat it as display-once.
   */
  async create(principal: Principal, dto: CreateServiceAccountDto): Promise<CredentialsView> {
    const salt = randomBytes(SALT_BYTES).toString('base64');
    const account = this.accounts.create({
      workspaceId: principal.workspaceId,
      name: dto.name,
      description: dto.description ?? null,
      salt,
      enabled: true,
      system: false,
      keyIssuedAt: new Date(),
      createdBy: principal.userId,
    });

    const saved = await this.save(account, dto.name);
    return this.withCredentials(saved, salt);
  }

  async update(principal: Principal, id: string, dto: UpdateServiceAccountDto): Promise<ServiceAccountView> {
    const account = await this.require(principal, id);

    if (dto.name !== undefined) account.name = dto.name;
    if (dto.description !== undefined) account.description = dto.description;
    if (dto.enabled !== undefined) account.enabled = dto.enabled;

    return toServiceAccountView(await this.save(account, account.name));
  }

  /**
   * Rotate the key by replacing the salt. Every previously issued secret stops verifying
   * the moment this commits — there is no overlap window, because the secret is a pure
   * function of the salt and the access key. Callers have to be updated together.
   */
  async rotateKey(principal: Principal, id: string): Promise<CredentialsView> {
    const account = await this.require(principal, id);
    const salt = randomBytes(SALT_BYTES).toString('base64');

    account.salt = salt;
    account.keyIssuedAt = new Date();

    return this.withCredentials(await this.accounts.save(account), salt);
  }

  /**
   * Mint a credential carrying a caller's attestation evidence.
   *
   * `secret_key = HMAC-SHA256(salt, access_key)` and the token lives *inside* the access
   * key (ADR-001 §2), so a holder of a plain credential cannot add its token and keep
   * signing — the secret it has verifies only the envelope it was minted for. Only the
   * control plane knows the salt, so only the control plane can mint the pair, which is
   * what this is.
   *
   * The salt is untouched. One salt yields a different secret for every envelope, so an
   * account can hand out an attested credential and the plain one it already issued at
   * the same time; rotation is still the single act that invalidates both.
   */
  async mintAttested(principal: Principal, id: string, dto: MintAttestedCredentialsDto): Promise<CredentialsView> {
    const account = await this.require(principal, id);

    const evidenceToken = dto.evidenceToken.trim();
    if (!evidenceToken) {
      // `@IsNotEmpty` passes a token of only whitespace, which trims to `''` and mints an
      // envelope the gateway reads as carrying a token — an empty one it can dereference
      // against nothing. For a confined account that is a credential which can only ever
      // fail closed, handed over as a success. Same rationale as `assertEvidenceSource`:
      // the secret is derived from the envelope, so this cannot be corrected afterwards.
      throw new BadRequestException('evidenceToken must not be blank');
    }

    const evidenceSource = dto.evidenceSource?.trim() || undefined;
    if (evidenceSource) assertEvidenceSource(evidenceSource);

    return this.withCredentials(account, await this.saltOf(account.id), { evidenceToken, evidenceSource });
  }

  async remove(principal: Principal, id: string): Promise<void> {
    const account = await this.require(principal, id);
    await this.accounts.remove(account);
  }

  /** Shared by the grant and confinement services, which are scoped to one account. */
  async require(principal: Principal, id: string): Promise<ServiceAccount> {
    const account = await this.accounts.findOne({
      where: { id, workspaceId: principal.workspaceId, system: false },
      relations: { grants: true, confinement: true },
    });
    if (!account) {
      throw new NotFoundException(`service account ${id} not found`);
    }
    return account;
  }

  /**
   * Read the salt on its own. `salt` is `select: false`, so no ordinary read of a
   * service account can leak it — including the `require` above, which is why minting
   * against an existing salt needs this second query.
   */
  private async saltOf(id: string): Promise<string> {
    const row = await this.accounts.findOne({ where: { id }, select: { id: true, salt: true } });
    if (!row) {
      // `require` just found it; a row that vanished in between is not a 404 to hand
      // back as though the caller had asked for something that never existed.
      throw new InternalServerErrorException(`service account ${id} disappeared while minting a credential`);
    }
    return row.salt;
  }

  /**
   * Default: no evidence in the envelope, which is an ordinary S3 credential and what
   * most service accounts should hold. `evidence` is passed only by {@link mintAttested}.
   */
  private withCredentials(account: ServiceAccount, salt: string, evidence?: Evidence): CredentialsView {
    const { accessKey, secretKey } = buildCredentials({ saId: account.id, ...evidence }, salt);
    return { serviceAccount: toServiceAccountView(account), accessKey, secretKey };
  }

  private async save(account: ServiceAccount, name: string): Promise<ServiceAccount> {
    try {
      return await this.accounts.save(account);
    } catch (error) {
      if (error instanceof QueryFailedError && (error.driverError as { code?: string })?.code === UNIQUE_VIOLATION) {
        throw new ConflictException(`a service account named "${name}" already exists`);
      }
      throw error;
    }
  }
}
