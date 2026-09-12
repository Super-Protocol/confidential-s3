import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import type { Principal } from '../auth/principal';
import { Bucket, ServiceAccountGrant } from '../db/entities';
import type { GrantParams } from './dto/params.dto';
import type { SetGrantDto } from './dto/service-account.dto';
import { type GrantView, toGrantView } from './service-account.view';
import { ServiceAccountsService } from './service-accounts.service';

/**
 * Per-bucket grants. One row per (service account, bucket); the gateway sees them
 * expanded into one rule per action through `gateway_policy_rules`, so nothing here
 * writes policy rows directly.
 */
@Injectable()
export class GrantsService {
  constructor(
    @InjectRepository(ServiceAccountGrant) private readonly grants: Repository<ServiceAccountGrant>,
    private readonly accounts: ServiceAccountsService,
  ) {}

  async list(principal: Principal, serviceAccountId: string): Promise<GrantView[]> {
    const account = await this.accounts.require(principal, serviceAccountId);
    return (account.grants ?? []).map(toGrantView);
  }

  /**
   * Upsert: the console edits a bucket's checkboxes and PUTs the result, so granting and
   * changing a grant are the same call.
   */
  async set(principal: Principal, params: GrantParams, dto: SetGrantDto): Promise<GrantView> {
    const account = await this.accounts.require(principal, params.id);

    // Both sides have to belong to the caller's workspace. Without this an id guessed
    // from another tenant would be granted access by a member of this one.
    const bucket = await this.grants.manager.findOne(Bucket, {
      where: { id: params.bucketId, workspaceId: principal.workspaceId },
    });
    if (!bucket) {
      throw new BadRequestException(`bucket ${params.bucketId} does not exist in this workspace`);
    }

    const existing = await this.grants.findOne({
      where: { serviceAccountId: account.id, bucketId: bucket.id },
    });
    const grant = existing ?? this.grants.create({ serviceAccountId: account.id, bucketId: bucket.id });
    grant.actions = dto.actions;

    return toGrantView(await this.grants.save(grant));
  }

  async revoke(principal: Principal, params: GrantParams): Promise<void> {
    const account = await this.accounts.require(principal, params.id);
    const grant = await this.grants.findOne({
      where: { serviceAccountId: account.id, bucketId: params.bucketId },
    });
    if (!grant) {
      throw new NotFoundException(`service account ${params.id} has no grant on bucket ${params.bucketId}`);
    }
    await this.grants.remove(grant);
  }
}
