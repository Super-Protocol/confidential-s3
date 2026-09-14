import { Body, Controller, Delete, Get, HttpCode, HttpStatus, Param, Patch, Post, Put } from '@nestjs/common';
import { CurrentUser } from '../auth/current-user.decorator';
import type { Principal } from '../auth/principal';
import { ConfinementService } from './confinement.service';
import { SetConfinementDto } from './dto/confinement.dto';
import { GrantParams, ServiceAccountParams } from './dto/params.dto';
import {
  CreateServiceAccountDto,
  MintAttestedCredentialsDto,
  SetGrantDto,
  UpdateServiceAccountDto,
} from './dto/service-account.dto';
import { GrantsService } from './grants.service';
import type { ConfinementView, CredentialsView, GrantView, ServiceAccountView } from './service-account.view';
import { ServiceAccountsService } from './service-accounts.service';

/**
 * Service accounts, their grants and their confinement.
 *
 * Open to both roles: machine credentials are how a `user` gets their own data in and
 * out, and every route is scoped to the caller's workspace.
 */
@Controller('service-accounts')
export class ServiceAccountsController {
  constructor(
    private readonly accounts: ServiceAccountsService,
    private readonly grants: GrantsService,
    private readonly confinement: ConfinementService,
  ) {}

  @Get()
  list(@CurrentUser() principal: Principal): Promise<ServiceAccountView[]> {
    return this.accounts.list(principal);
  }

  /** The response carries the only copy of the secret key there will ever be. */
  @Post()
  create(@CurrentUser() principal: Principal, @Body() dto: CreateServiceAccountDto): Promise<CredentialsView> {
    return this.accounts.create(principal, dto);
  }

  @Get(':id')
  get(@CurrentUser() principal: Principal, @Param() params: ServiceAccountParams): Promise<ServiceAccountView> {
    return this.accounts.get(principal, params.id);
  }

  @Patch(':id')
  update(
    @CurrentUser() principal: Principal,
    @Param() params: ServiceAccountParams,
    @Body() dto: UpdateServiceAccountDto,
  ): Promise<ServiceAccountView> {
    return this.accounts.update(principal, params.id, dto);
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  remove(@CurrentUser() principal: Principal, @Param() params: ServiceAccountParams): Promise<void> {
    return this.accounts.remove(principal, params.id);
  }

  /** Rotate: issues a new pair and invalidates the previous secret immediately. */
  @Post(':id/keys')
  @HttpCode(HttpStatus.OK)
  rotateKey(@CurrentUser() principal: Principal, @Param() params: ServiceAccountParams): Promise<CredentialsView> {
    return this.accounts.rotateKey(principal, params.id);
  }

  /**
   * Mint an additional credential whose envelope carries a caller's evidence token.
   *
   * Not a rotation: the salt is untouched, so credentials already issued for this
   * account keep working. What it hands back is a second, narrower key for the same
   * account — narrower because a confinement policy can admit it and refuse the plain
   * one, which is the point of the whole flow.
   */
  @Post(':id/credentials')
  @HttpCode(HttpStatus.OK)
  mintAttested(
    @CurrentUser() principal: Principal,
    @Param() params: ServiceAccountParams,
    @Body() dto: MintAttestedCredentialsDto,
  ): Promise<CredentialsView> {
    return this.accounts.mintAttested(principal, params.id, dto);
  }

  @Get(':id/grants')
  listGrants(@CurrentUser() principal: Principal, @Param() params: ServiceAccountParams): Promise<GrantView[]> {
    return this.grants.list(principal, params.id);
  }

  @Put(':id/grants/:bucketId')
  setGrant(
    @CurrentUser() principal: Principal,
    @Param() params: GrantParams,
    @Body() dto: SetGrantDto,
  ): Promise<GrantView> {
    return this.grants.set(principal, params, dto);
  }

  @Delete(':id/grants/:bucketId')
  @HttpCode(HttpStatus.NO_CONTENT)
  revokeGrant(@CurrentUser() principal: Principal, @Param() params: GrantParams): Promise<void> {
    return this.grants.revoke(principal, params);
  }

  /** 404 while the account is unconfined, which is the default (ADR-001 §8). */
  @Get(':id/policy')
  getPolicy(@CurrentUser() principal: Principal, @Param() params: ServiceAccountParams): Promise<ConfinementView> {
    return this.confinement.get(principal, params.id);
  }

  @Put(':id/policy')
  setPolicy(
    @CurrentUser() principal: Principal,
    @Param() params: ServiceAccountParams,
    @Body() dto: SetConfinementDto,
  ): Promise<ConfinementView> {
    return this.confinement.set(principal, params.id, dto);
  }

  @Delete(':id/policy')
  @HttpCode(HttpStatus.NO_CONTENT)
  removePolicy(@CurrentUser() principal: Principal, @Param() params: ServiceAccountParams): Promise<void> {
    return this.confinement.remove(principal, params.id);
  }
}
