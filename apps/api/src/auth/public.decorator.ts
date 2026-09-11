import { SetMetadata } from '@nestjs/common';

export const IS_PUBLIC = 'confidential-s3:public';

/**
 * Marks an endpoint reachable without a session: login, token redemption and the
 * Kubernetes probes. Everything else is authenticated by the globally registered
 * `AuthGuard`, so forgetting this decorator fails closed.
 */
export const Public = () => SetMetadata(IS_PUBLIC, true);
