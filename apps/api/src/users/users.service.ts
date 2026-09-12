import { BadRequestException, ConflictException, Inject, Injectable, NotFoundException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { QueryFailedError, Repository } from 'typeorm';
import type { Principal } from '../auth/principal';
import { APP_CONFIG, type AppConfig } from '../config/env';
import { expiresInHours, issueToken } from '../crypto/one-time-token';
import { User } from '../db/entities';
import type { CreateUserDto, UpdateUserDto } from './dto/user.dto';
import { type InviteView, toUserView, type UserView } from './user.view';

const UNIQUE_VIOLATION = '23505';

@Injectable()
export class UsersService {
  constructor(
    @InjectRepository(User) private readonly users: Repository<User>,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  async list(principal: Principal): Promise<UserView[]> {
    const users = await this.users.find({
      where: { workspaceId: principal.workspaceId },
      order: { createdAt: 'ASC' },
    });
    return users.map(toUserView);
  }

  async get(principal: Principal, id: string): Promise<UserView> {
    return toUserView(await this.require(principal, id));
  }

  /**
   * Create a user in the caller's workspace and arm a one-time invite token. There is no
   * SMTP dependency (ADR-001 §7), so the token comes back in the response for the admin
   * to hand over; it is shown once and only its digest is stored.
   */
  async create(principal: Principal, dto: CreateUserDto): Promise<InviteView> {
    const { token, hash } = issueToken();
    const expiresAt = expiresInHours(this.config.inviteTokenTtlHours);

    const user = this.users.create({
      workspaceId: principal.workspaceId,
      email: dto.email.toLowerCase(),
      role: dto.role,
      status: 'invited',
      passwordHash: null,
      bootstrapTokenHash: hash,
      bootstrapTokenExpiresAt: expiresAt,
    });

    try {
      return { user: toUserView(await this.users.save(user)), inviteToken: token, expiresAt };
    } catch (error) {
      if (error instanceof QueryFailedError && (error.driverError as { code?: string })?.code === UNIQUE_VIOLATION) {
        throw new ConflictException(`${dto.email} already has an account`);
      }
      throw error;
    }
  }

  /**
   * Re-arm a one-time token for an existing user. With no mail server this is also the
   * password-reset path, so it clears the current password: until the new token is
   * redeemed the account cannot sign in, which is the point of a reset.
   */
  async reinvite(principal: Principal, id: string): Promise<InviteView> {
    const user = await this.require(principal, id);
    const { token, hash } = issueToken();
    const expiresAt = expiresInHours(this.config.inviteTokenTtlHours);

    // Only when the target is the admin holding the workspace open: resetting an
    // ordinary member's password locks nobody out.
    if (user.status === 'active' && user.role === 'admin') {
      await this.guardLastAdmin(user, 'reset the password of');
    }

    user.status = 'invited';
    user.passwordHash = null;
    user.bootstrapTokenHash = hash;
    user.bootstrapTokenExpiresAt = expiresAt;

    return { user: toUserView(await this.users.save(user)), inviteToken: token, expiresAt };
  }

  async update(principal: Principal, id: string, dto: UpdateUserDto): Promise<UserView> {
    const user = await this.require(principal, id);

    if (dto.role && dto.role !== user.role && user.role === 'admin') {
      await this.guardLastAdmin(user, 'demote');
    }
    if (dto.status && dto.status !== user.status && dto.status !== 'active' && user.role === 'admin') {
      await this.guardLastAdmin(user, 'disable');
    }

    Object.assign(user, dto);
    return toUserView(await this.users.save(user));
  }

  async remove(principal: Principal, id: string): Promise<void> {
    const user = await this.require(principal, id);
    if (user.id === principal.userId) {
      throw new BadRequestException('you cannot delete your own account');
    }
    if (user.role === 'admin') {
      await this.guardLastAdmin(user, 'delete');
    }
    await this.users.remove(user);
  }

  private async require(principal: Principal, id: string): Promise<User> {
    const user = await this.users.findOne({ where: { id, workspaceId: principal.workspaceId } });
    if (!user) {
      throw new NotFoundException(`user ${id} not found`);
    }
    return user;
  }

  /**
   * A workspace with no admin who can sign in has no way back: nobody could re-invite
   * anyone. Every route to that state — demotion, disabling, deletion, password reset —
   * is refused for the last one.
   */
  private async guardLastAdmin(user: User, action: string): Promise<void> {
    const remaining = await this.users.count({
      where: { workspaceId: user.workspaceId, role: 'admin', status: 'active' },
    });
    if (remaining <= 1) {
      throw new BadRequestException(`cannot ${action} the only active admin of this workspace`);
    }
  }
}
