import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import type { Principal } from '../auth/principal';
import { ConfinementPolicy } from '../db/entities';
import { ConditionsValidator } from './conditions.validator';
import type { SetConfinementDto } from './dto/confinement.dto';
import { type ConfinementView, toConfinementView } from './service-account.view';
import { ServiceAccountsService } from './service-accounts.service';

/** A Rego module has to declare its package before the gateway can name it. */
const REGO_PACKAGE = /^\s*package\s+[A-Za-z_][\w.]*\s*$/m;

/**
 * Caller confinement for one service account (ADR-001 §8).
 *
 * No policy is the default and means unconfined, so `GET` legitimately answers 404 and
 * `DELETE` is how a service account goes back to behaving like an ordinary S3 credential.
 */
@Injectable()
export class ConfinementService {
  constructor(
    @InjectRepository(ConfinementPolicy) private readonly policies: Repository<ConfinementPolicy>,
    private readonly accounts: ServiceAccountsService,
    private readonly conditions: ConditionsValidator,
  ) {}

  async get(principal: Principal, serviceAccountId: string): Promise<ConfinementView> {
    const account = await this.accounts.require(principal, serviceAccountId);
    if (!account.confinement) {
      throw new NotFoundException(`service account ${serviceAccountId} is unconfined`);
    }
    return toConfinementView(account.confinement);
  }

  async set(principal: Principal, serviceAccountId: string, dto: SetConfinementDto): Promise<ConfinementView> {
    const account = await this.accounts.require(principal, serviceAccountId);
    const fields = this.validate(dto);

    const policy =
      (await this.policies.findOne({ where: { serviceAccountId: account.id } })) ??
      this.policies.create({ serviceAccountId: account.id });

    Object.assign(policy, { mode: dto.mode, ...fields });
    return toConfinementView(await this.policies.save(policy));
  }

  /** Remove confinement: the account admits any client again. */
  async remove(principal: Principal, serviceAccountId: string): Promise<void> {
    const account = await this.accounts.require(principal, serviceAccountId);
    const result = await this.policies.delete({ serviceAccountId: account.id });
    if (!result.affected) {
      throw new NotFoundException(`service account ${serviceAccountId} is unconfined`);
    }
  }

  private validate(dto: SetConfinementDto): Pick<ConfinementPolicy, 'conditions' | 'rego'> {
    if (dto.mode === 'simple') {
      if (!dto.conditions || dto.rego) {
        throw new BadRequestException('simple mode takes conditions and no rego');
      }
      this.conditions.assertValid(dto.conditions);
      return { conditions: dto.conditions, rego: null };
    }

    if (!dto.rego || dto.conditions) {
      throw new BadRequestException('advanced mode takes rego and no conditions');
    }
    // A cheap shape check, not a compile: the Rego is compiled by the gateway, which is
    // the only component with the engine. What this does catch is the common paste error
    // of a rule body with no package declaration, which would otherwise surface as a
    // data-plane failure long after the policy was saved.
    if (!REGO_PACKAGE.test(dto.rego)) {
      throw new BadRequestException('the rego module must declare a package, e.g. `package sa_policy`');
    }
    return { conditions: null, rego: dto.rego };
  }
}
