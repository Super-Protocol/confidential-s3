import { randomBytes } from 'node:crypto';
import { buildCredentials, CONSOLE_GRANT_ACTIONS, type Credentials } from '@confidential-s3/contracts';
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
 * Credentials for the console's file browser.
 *
 * The console reaches objects through the S3 data plane, not around it: whatever the
 * gateway does for a bucket — pass-through, re-signing, decryption — the browser gets
 * for free, and the control plane never grows a second, subtly different implementation
 * of listing or reading an object. But the gateway authenticates service accounts and
 * nothing else, so the console needs one.
 *
 * It is one per workspace, created on first use, and granted on a bucket the first time
 * that bucket is browsed. That grant is not an escalation: every member of a workspace
 * can already create a service account and grant it every bucket, and the object routes
 * that use these credentials check the caller's session and workspace first.
 */
@Injectable()
export class ConsoleCredentialsService {
  constructor(
    @InjectRepository(ServiceAccount) private readonly accounts: Repository<ServiceAccount>,
    @InjectRepository(ServiceAccountGrant) private readonly grants: Repository<ServiceAccountGrant>,
  ) {}

  /** Credentials that can act on `bucketId`, minting the account and grant if needed. */
  async forBucket(workspaceId: string, bucketId: string): Promise<Credentials> {
    const account = await this.account(workspaceId);
    await this.ensureGrant(account.id, bucketId);
    return buildCredentials({ saId: account.id }, account.salt);
  }

  /** The workspace's console account, with its salt — created on first use. */
  private async account(workspaceId: string): Promise<ServiceAccount> {
    const existing = await this.find(workspaceId);
    if (existing) return existing;

    const created = this.accounts.create({
      workspaceId,
      name: CONSOLE_SERVICE_ACCOUNT_NAME,
      description: 'Used by the console to browse objects. Managed automatically.',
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
        const winner = await this.find(workspaceId);
        if (winner) return winner;
      }
      throw error;
    }
  }

  private find(workspaceId: string): Promise<ServiceAccount | null> {
    return this.accounts.findOne({
      where: { workspaceId, system: true },
      // `salt` is `select: false` on the entity, so that no ordinary read of a service
      // account can leak it; here it is the whole point of the read.
      select: { id: true, workspaceId: true, salt: true },
    });
  }

  private async ensureGrant(serviceAccountId: string, bucketId: string): Promise<void> {
    const existing = await this.grants.findOne({ where: { serviceAccountId, bucketId } });
    if (existing) return;

    const grant = this.grants.create({ serviceAccountId, bucketId, actions: [...CONSOLE_GRANT_ACTIONS] });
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
