import { BadRequestException, Inject, Injectable, UnauthorizedException } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { APP_CONFIG, type AppConfig } from '../config/env';
import { tokenMatches } from '../crypto/one-time-token';
import { hashPassword, verifyPassword } from '../crypto/password';
import { User } from '../db/entities';
import type { ChangePasswordDto, LoginDto, RedeemTokenDto } from './dto/auth.dto';
import { claimsFor, type Principal } from './principal';

export type Session = {
  accessToken: string;
  expiresIn: number;
  user: { id: string; email: string; role: string; workspaceId: string };
};

@Injectable()
export class AuthService {
  constructor(
    @InjectRepository(User) private readonly users: Repository<User>,
    private readonly jwt: JwtService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  async login(dto: LoginDto): Promise<Session> {
    const user = await this.findByEmail(dto.email);

    // One message and one code for every failure below: an unknown address, an
    // unredeemed invite and a wrong password are indistinguishable to the caller, so
    // the login form cannot be used to enumerate who has an account here.
    const ok = await verifyPassword(dto.password, user?.passwordHash ?? null);
    if (!user || !ok || user.status !== 'active') {
      throw new UnauthorizedException('invalid email or password');
    }

    return this.issueSession(user);
  }

  /**
   * Redeem a one-time token: the deployment's bootstrap token for the first admin, or
   * an invite token for anyone added afterwards. Both land here because they are the
   * same flow — the only difference is who armed the token.
   */
  async redeemToken(dto: RedeemTokenDto): Promise<Session> {
    const user = await this.findByEmail(dto.email);
    const invalid = new UnauthorizedException('invalid or expired token');

    if (user?.status !== 'invited' || !tokenMatches(dto.token, user.bootstrapTokenHash)) {
      throw invalid;
    }
    if (user.bootstrapTokenExpiresAt && user.bootstrapTokenExpiresAt.getTime() <= Date.now()) {
      throw invalid;
    }

    user.passwordHash = await hashPassword(dto.password);
    user.status = 'active';
    // Single use: the token is spent whether or not the session that follows is kept.
    user.bootstrapTokenHash = null;
    user.bootstrapTokenExpiresAt = null;
    await this.users.save(user);

    return this.issueSession(user);
  }

  async changePassword(principal: Principal, dto: ChangePasswordDto): Promise<void> {
    const user = await this.users.findOne({ where: { id: principal.userId } });
    if (!user || !(await verifyPassword(dto.currentPassword, user.passwordHash))) {
      throw new UnauthorizedException('the current password is incorrect');
    }
    if (dto.newPassword === dto.currentPassword) {
      throw new BadRequestException('the new password must differ from the current one');
    }

    user.passwordHash = await hashPassword(dto.newPassword);
    await this.users.save(user);
  }

  private findByEmail(email: string): Promise<User | null> {
    return this.users.createQueryBuilder('user').where('lower(user.email) = lower(:email)', { email }).getOne();
  }

  private async issueSession(user: User): Promise<Session> {
    const expiresIn = this.config.sessionTtlHours * 60 * 60;
    const principal: Principal = {
      userId: user.id,
      workspaceId: user.workspaceId,
      role: user.role,
      email: user.email,
    };

    return {
      accessToken: await this.jwt.signAsync(claimsFor(principal), { expiresIn }),
      expiresIn,
      user: { id: user.id, email: user.email, role: user.role, workspaceId: user.workspaceId },
    };
  }
}
