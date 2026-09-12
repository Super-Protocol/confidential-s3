import { BadRequestException, ConflictException, Injectable, NotFoundException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { QueryFailedError, Repository } from 'typeorm';
import type { Principal } from '../auth/principal';
import { SecretsService } from '../crypto/secrets.service';
import { BackStorage } from '../db/entities';
import { type BackStorageView, toBackStorageView } from './back-storage.view';
import type { CreateBackStorageDto, UpdateBackStorageDto } from './dto/back-storage.dto';

const UNIQUE_VIOLATION = '23505';
const FOREIGN_KEY_VIOLATION = '23503';
const DEFAULT_REGION = 'us-east-1';

@Injectable()
export class BackStoragesService {
  constructor(
    @InjectRepository(BackStorage) private readonly storages: Repository<BackStorage>,
    private readonly secrets: SecretsService,
  ) {}

  async list(principal: Principal): Promise<BackStorageView[]> {
    const storages = await this.storages.find({
      where: { workspaceId: principal.workspaceId },
      order: { name: 'ASC' },
    });
    return storages.map((storage) => this.view(storage));
  }

  async get(principal: Principal, id: string): Promise<BackStorageView> {
    return this.view(await this.require(principal, id));
  }

  async create(principal: Principal, dto: CreateBackStorageDto): Promise<BackStorageView> {
    const storage = this.storages.create({
      workspaceId: principal.workspaceId,
      name: dto.name,
      endpoint: dto.endpoint,
      region: dto.region ?? DEFAULT_REGION,
      forcePathStyle: dto.forcePathStyle ?? true,
      accessKeyIdEnc: this.secrets.seal('back_storage.access_key_id', dto.accessKeyId),
      secretAccessKeyEnc: this.secrets.seal('back_storage.secret_access_key', dto.secretAccessKey),
      createdBy: principal.userId,
    });

    return this.view(await this.save(storage, dto.name));
  }

  async update(principal: Principal, id: string, dto: UpdateBackStorageDto): Promise<BackStorageView> {
    const storage = await this.require(principal, id);

    // Rotating one half of a credential pair and leaving the other is always a mistake —
    // and one that only shows up later as a data-plane 403.
    if ((dto.accessKeyId === undefined) !== (dto.secretAccessKey === undefined)) {
      throw new BadRequestException('accessKeyId and secretAccessKey must be changed together');
    }

    if (dto.name !== undefined) storage.name = dto.name;
    if (dto.endpoint !== undefined) storage.endpoint = dto.endpoint;
    if (dto.region !== undefined) storage.region = dto.region;
    if (dto.forcePathStyle !== undefined) storage.forcePathStyle = dto.forcePathStyle;
    if (dto.accessKeyId !== undefined && dto.secretAccessKey !== undefined) {
      storage.accessKeyIdEnc = this.secrets.seal('back_storage.access_key_id', dto.accessKeyId);
      storage.secretAccessKeyEnc = this.secrets.seal('back_storage.secret_access_key', dto.secretAccessKey);
    }

    return this.view(await this.save(storage, storage.name));
  }

  async remove(principal: Principal, id: string): Promise<void> {
    const storage = await this.require(principal, id);
    try {
      await this.storages.remove(storage);
    } catch (error) {
      // ON DELETE RESTRICT from `buckets`: unregistering a backend that still has
      // buckets would leave them pointing at nothing.
      if (this.isDriverError(error, FOREIGN_KEY_VIOLATION)) {
        throw new ConflictException('this back storage still has buckets — delete them first');
      }
      throw error;
    }
  }

  private async require(principal: Principal, id: string): Promise<BackStorage> {
    const storage = await this.storages.findOne({ where: { id, workspaceId: principal.workspaceId } });
    if (!storage) {
      throw new NotFoundException(`back storage ${id} not found`);
    }
    return storage;
  }

  private async save(storage: BackStorage, name: string): Promise<BackStorage> {
    try {
      return await this.storages.save(storage);
    } catch (error) {
      if (this.isDriverError(error, UNIQUE_VIOLATION)) {
        throw new ConflictException(`a back storage named "${name}" already exists`);
      }
      throw error;
    }
  }

  private view(storage: BackStorage): BackStorageView {
    return toBackStorageView(storage, this.secrets.open('back_storage.access_key_id', storage.accessKeyIdEnc));
  }

  private isDriverError(error: unknown, code: string): boolean {
    return error instanceof QueryFailedError && (error.driverError as { code?: string })?.code === code;
  }
}
