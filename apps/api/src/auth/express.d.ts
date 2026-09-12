import type { Principal } from './principal';

declare global {
  namespace Express {
    interface Request {
      /** Set by `AuthGuard`; absent on `@Public()` routes. */
      principal?: Principal;
    }
  }
}
