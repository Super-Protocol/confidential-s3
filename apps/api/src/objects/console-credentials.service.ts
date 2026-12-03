import { randomBytes } from 'node:crypto';
import {
  buildCredentials,
  CONSOLE_BYPASS_GRANT_ACTIONS,
  CONSOLE_GRANT_ACTIONS,
  type Credentials,
  type PolicyAction,
} from '@confidential-s3/contracts';
import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { QueryFailedError, Repository } from 'typeorm';
import { ServiceAccount, ServiceAccountGrant } from '../db/entities';

const UNIQUE_VIOLATION = '23505';
const SALT_BYTES = 32;

/**
 * The name the console's own service account carries in the database. Visible only to
 * someone reading rows directly — the API never lists it.
 */
export const CONSOLE_SERVICE_ACCOUNT_NAME = 'console';

/**
 * The second one: the only credential in the deployment that the control plane will sign
 * a `x-amz-bypass-governance-retention` request with.
 *
 * Separate from the browsing account on purpose (ADR-002 §6). The key that signs every
 * listing, download and upload holds no `lock_bypass`, so it cannot delete or overwrite
 * an object a `GOVERNANCE` retention is protecting; this one is minted the first time an
 * admin asks for a bypass, on the bucket they asked for it on.
 *
 * It is minted *before* the request is signed, so its row records that an override was
 * asked for and not that one happened — a gateway that refuses the request still leaves
 * the grant behind. The point of the split is the blast radius of the credential in
 * constant use, not an audit trail.
 */
export const CONSOLE_BYPASS_SERVICE_ACCOUNT_NAME = 'console-bypass';

/**
 * Credentials for the console's file browser.
 *
 * The console reaches objects through the S3 data plane, not around it: whatever the
 * gateway does for a bucket — pass-through, re-signing, decryption — the browser gets
 * for free, and the control plane never grows a second, subtly different implementation
 * of listing or reading an object. But the gateway authenticates service accounts and
 * nothing else, so the console needs one.
 *
 * There are two, both per workspace, both created on first use and both granted on a
 * bucket the first time they are needed for it. The browsing one is what every listing,
 * download and upload is signed with; the bypass one exists only where an admin has asked
 * to bypass a `GOVERNANCE` retention, and is the only credential here that can.
 * Splitting them is what keeps the key in constant use from being able to delete an
 * object a retention is protecting.
 *
 * Neither grant is an escalation: every member of a workspace can already create a
 * service account and grant it every bucket, and the object routes that use these
 * credentials check the caller's session, workspace and — for the bypass — role first.
 */
@Injectable()
export class ConsoleCredentialsService {
  constructor(
    @InjectRepository(ServiceAccount) private readonly accounts: Repository<ServiceAccount>,
    @InjectRepository(ServiceAccountGrant) private readonly grants: Repository<ServiceAccountGrant>,
  ) {}

  /** Credentials that can act on `bucketId`, minting the account and grant if needed. */
  async forBucket(workspaceId: string, bucketId: string): Promise<Credentials> {
    return this.mint(workspaceId, bucketId, {
      name: CONSOLE_SERVICE_ACCOUNT_NAME,
      description: 'Used by the console to browse objects. Managed automatically.',
      actions: CONSOLE_GRANT_ACTIONS,
    });
  }

  /**
   * Credentials that may send `x-amz-bypass-governance-retention` on `bucketId`.
   *
   * The caller is responsible for having established that the signed-in human may bypass
   * — this method mints the capability, it does not authorize it. Nothing else in the
   * control plane asks for these, so the account and the grant come into existence the
   * first time a bypass is actually performed.
   */
  async bypassForBucket(workspaceId: string, bucketId: string): Promise<Credentials> {
    return this.mint(workspaceId, bucketId, {
      name: CONSOLE_BYPASS_SERVICE_ACCOUNT_NAME,
      description: 'Used by the console when an admin bypasses a GOVERNANCE retention. Managed automatically.',
      actions: CONSOLE_BYPASS_GRANT_ACTIONS,
    });
  }

  /**
   * When one of the console's own accounts was last granted this bucket, or `null` if
   * neither ever was.
   *
   * Read on a failure path and nowhere else: a grant written seconds ago is a grant the
   * gateway's policy cache has not seen yet, which is what turns its `AccessDenied` into
   * "not provisioned yet" rather than "not allowed" (see `gateway-sync.ts`). The newest
   * of the two accounts' grants is the answer, because the bypass account is granted the
   * bucket the first time an admin overrides a retention on it — long after the
   * browsing account was, and with the same window to live through.
   */
  async lastGrantedAt(workspaceId: string, bucketId: string): Promise<Date | null> {
    const row = await this.grants
      .createQueryBuilder('grant')
      .innerJoin('grant.serviceAccount', 'account')
      .select('MAX(grant.createdAt)', 'grantedAt')
      .where('grant.bucketId = :bucketId', { bucketId })
      .andWhere('account.workspaceId = :workspaceId', { workspaceId })
      .andWhere('account.name IN (:...names)', {
        names: [CONSOLE_SERVICE_ACCOUNT_NAME, CONSOLE_BYPASS_SERVICE_ACCOUNT_NAME],
      })
      .getRawOne<{ grantedAt: Date | null }>();

    return row?.grantedAt ?? null;
  }

  private async mint(
    workspaceId: string,
    bucketId: string,
    spec: { name: string; description: string; actions: readonly PolicyAction[] },
  ): Promise<Credentials> {
    const account = await this.account(workspaceId, spec);
    await this.ensureGrant(account.id, bucketId, spec.actions);
    return buildCredentials({ saId: account.id }, account.salt);
  }

  /** One of the workspace's system accounts, with its salt — created on first use. */
  private async account(workspaceId: string, spec: { name: string; description: string }): Promise<ServiceAccount> {
    const existing = await this.find(workspaceId, spec.name);
    if (existing) return existing;

    const created = this.accounts.create({
      workspaceId,
      name: spec.name,
      description: spec.description,
      salt: randomBytes(SALT_BYTES).toString('base64'),
      enabled: true,
      system: true,
      keyIssuedAt: new Date(),
      createdBy: null,
    });

    try {
      return await this.accounts.save(created);
    } catch (error) {
      // Two console requests on a fresh workspace race here; the partial unique index
      // decides which one wins and the loser reads the winner's row.
      if (error instanceof QueryFailedError && (error.driverError as { code?: string })?.code === UNIQUE_VIOLATION) {
        const winner = await this.find(workspaceId, spec.name);
        if (winner) return winner;
      }
      throw error;
    }
  }

  private find(workspaceId: string, name: string): Promise<ServiceAccount | null> {
    return this.accounts.findOne({
      where: { workspaceId, name, system: true },
      // `salt` is `select: false` on the entity, so that no ordinary read of a service
      // account can leak it; here it is the whole point of the read.
      select: { id: true, workspaceId: true, salt: true },
    });
  }

  private async ensureGrant(
    serviceAccountId: string,
    bucketId: string,
    actions: readonly PolicyAction[],
  ): Promise<void> {
    const existing = await this.grants.findOne({ where: { serviceAccountId, bucketId } });
    if (existing) return;

    const grant = this.grants.create({ serviceAccountId, bucketId, actions: [...actions] });
    try {
      await this.grants.save(grant);
    } catch (error) {
      // Same race as above, one level down. An existing row is the outcome either way.
      if (!(error instanceof QueryFailedError && (error.driverError as { code?: string })?.code === UNIQUE_VIOLATION)) {
        throw error;
      }
    }
  }
}
