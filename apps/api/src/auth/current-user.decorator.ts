import { createParamDecorator, ExecutionContext } from '@nestjs/common';
import type { Request } from 'express';
import type { Principal } from './principal';

/** The authenticated caller. Only valid on handlers the {@link AuthGuard} covers. */
export const CurrentUser = createParamDecorator((_data: unknown, context: ExecutionContext): Principal => {
  const { principal } = context.switchToHttp().getRequest<Request>();
  if (!principal) {
    throw new Error('CurrentUser used on a handler that is not authenticated');
  }
  return principal;
});
