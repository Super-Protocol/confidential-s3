import { randomBytes } from 'node:crypto';
import { buildCredentials } from '@confidential-s3/contracts';
import { ConflictException, Injectable, NotFoundException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { QueryFailedError, Repository } from 'typeorm';
import type { Principal } from '../auth/principal';
import { ServiceAccount } from '../db/entities';
import type { CreateServiceAccountDto, UpdateServiceAccountDto } from './dto/service-account.dto';
import { type CredentialsView, type ServiceAccountView, toServiceAccountView } from './service-account.view';

const UNIQUE_VIOLATION = '23505';
const SALT_BYTES = 32;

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

  private withCredentials(account: ServiceAccount, salt: string): CredentialsView {
    // No evidence token: the credential a service account is issued is an ordinary S3
    // one. A confined caller adds its own token to the envelope, which is why the secret
    // is bound to the access key rather than issued alongside it.
    const { accessKey, secretKey } = buildCredentials({ saId: account.id }, salt);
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
