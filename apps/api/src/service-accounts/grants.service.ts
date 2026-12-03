import type { PolicyAction } from '@confidential-s3/contracts';
import { BadRequestException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import type { Principal } from '../auth/principal';
import { Bucket, ServiceAccountGrant } from '../db/entities';
import type { GrantParams } from './dto/params.dto';
import type { SetGrantDto } from './dto/service-account.dto';
import { type GrantView, toGrantView } from './service-account.view';
import { ServiceAccountsService } from './service-accounts.service';

/**
 * The one action this service will not hand out to anybody who asks.
 *
 * `lock_bypass` is what overrides a `GOVERNANCE` retention (ADR-002 §6), and a grant
 * carrying it is an S3 key that can do so from any client. The console offers the
 * override to an `admin` alone, and that is worth nothing unless the *grant* is
 * admin-only too: otherwise a `user` mints a service account with `lock_bypass` and
 * `delete` and walks around the console entirely.
 */
const ADMIN_ONLY_ACTIONS: readonly PolicyAction[] = ['lock_bypass'];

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
    assertMayGrant(principal, dto.actions, existing?.actions ?? []);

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

/**
 * Who may *add* an admin-only action.
 *
 * `added`, not `present`: a `user` editing a grant an admin set up has to be able to save
 * it without the save being read as them granting `lock_bypass` to themselves. The editor
 * sends the whole action set on every save, so a rule about what the set *contains* would
 * make every other checkbox on that bucket unusable for a `user` — which is how a
 * well-meant restriction turns into "clear the box you cannot see". Narrowing is always
 * allowed: a `user` can drop the action, or revoke the grant outright.
 */
function assertMayGrant(principal: Principal, next: PolicyAction[], current: PolicyAction[]): void {
  if (principal.role === 'admin') return;

  const added = ADMIN_ONLY_ACTIONS.filter((action) => next.includes(action) && !current.includes(action));
  if (added.length > 0) {
    throw new ForbiddenException(
      `granting ${added.join(', ')} requires the admin role: it overrides a GOVERNANCE retention from any S3 client`,
    );
  }
}
