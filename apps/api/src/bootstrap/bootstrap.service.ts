import { Inject, Injectable, Logger, OnApplicationBootstrap } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource, type EntityManager } from 'typeorm';
import { APP_CONFIG, type AppConfig } from '../config/env';
import { expiresInHours, hashToken } from '../crypto/one-time-token';
import { User, Workspace } from '../db/entities';
import { slugify } from './slug';

/**
 * Seeds the deployment's first workspace and admin from the marketplace consumer
 * (ADR-001 §7): the address is `consumer.user.email` and first sign-in redeems a
 * `generated` + `sensitive` bootstrap token surfaced as a `type: secret` output.
 *
 * Runs on every boot and is idempotent, because a marketplace deployment restarts and
 * nobody is around to run a seed command.
 */
@Injectable()
export class BootstrapService implements OnApplicationBootstrap {
  private readonly logger = new Logger(BootstrapService.name);

  constructor(
    @InjectDataSource() private readonly dataSource: DataSource,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  async onApplicationBootstrap(): Promise<void> {
    // One transaction so two replicas starting together cannot both create the
    // workspace; the loser fails the unique index on the slug and retries into the
    // existing row on its next boot.
    await this.dataSource.transaction((manager) => this.seed(manager));
  }

  private async seed(manager: EntityManager): Promise<void> {
    const { adminEmail, token, workspaceName, tokenTtlHours } = this.config.bootstrap;

    const admin = await manager
      .createQueryBuilder(User, 'user')
      .where('lower(user.email) = lower(:email)', { email: adminEmail })
      .getOne();

    if (admin?.status === 'active') {
      // Never re-arm over a live account. If this ran on every restart the deploy-time
      // token would be a standing password-reset for the admin, readable by anyone who
      // can see the deployment's parameters.
      return;
    }

    const workspace = await this.ensureWorkspace(manager, workspaceName);
    const fields = {
      bootstrapTokenHash: hashToken(token),
      bootstrapTokenExpiresAt: expiresInHours(tokenTtlHours),
    };

    if (admin) {
      // Still unredeemed. Re-arming from the current configuration is the recovery path
      // for an expired or mislaid token: redeploy with a new one and it takes effect.
      Object.assign(admin, fields);
      await manager.save(admin);
      this.logger.log(`re-armed the bootstrap token for ${adminEmail}`);
      return;
    }

    await manager.save(
      manager.create(User, {
        workspaceId: workspace.id,
        email: adminEmail,
        role: 'admin',
        status: 'invited',
        passwordHash: null,
        ...fields,
      }),
    );
    this.logger.log(`seeded workspace "${workspace.name}" with admin ${adminEmail}`);
  }

  private async ensureWorkspace(manager: EntityManager, name: string): Promise<Workspace> {
    const slug = slugify(name);
    const existing = await manager.findOne(Workspace, { where: { slug } });
    return existing ?? manager.save(manager.create(Workspace, { name, slug }));
  }
}
