import { CanActivate, ExecutionContext, ForbiddenException, Injectable, SetMetadata } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { Request } from 'express';
import type { UserRole } from '../db/entities';

export const REQUIRED_ROLES = 'confidential-s3:roles';

/** Restricts a handler to the listed roles. Without it, any workspace member may call. */
export const Roles = (...roles: UserRole[]) => SetMetadata(REQUIRED_ROLES, roles);

/**
 * Note that the role checked here is the one in the caller's token, not the one in the
 * database: sessions are stateless, so a demotion does not take effect until the token
 * expires. See "Known property" in the app README before relying on this for anything
 * time-sensitive.
 */
@Injectable()
export class RolesGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}

  canActivate(context: ExecutionContext): boolean {
    const roles = this.reflector.getAllAndOverride<UserRole[]>(REQUIRED_ROLES, [
      context.getHandler(),
      context.getClass(),
    ]);
    if (!roles?.length) return true;

    const { principal } = context.switchToHttp().getRequest<Request>();
    // No principal here means the handler is @Public() and @Roles() at once, which is a
    // wiring mistake rather than a request the caller can fix.
    if (!principal || !roles.includes(principal.role)) {
      throw new ForbiddenException(`this action requires the ${roles.join(' or ')} role`);
    }
    return true;
  }
}
