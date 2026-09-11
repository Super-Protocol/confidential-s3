import type { UserRole } from '../db/entities';

/** The authenticated caller, as carried in a session token and attached to a request. */
export type Principal = {
  userId: string;
  workspaceId: string;
  role: UserRole;
  email: string;
};

/** Session token claims. Short names keep the token small; `sub` is the user id. */
export type SessionClaims = {
  sub: string;
  wsp: string;
  role: UserRole;
  email: string;
};

export function principalFromClaims(claims: SessionClaims): Principal {
  return { userId: claims.sub, workspaceId: claims.wsp, role: claims.role, email: claims.email };
}

export function claimsFor(principal: Principal): SessionClaims {
  return { sub: principal.userId, wsp: principal.workspaceId, role: principal.role, email: principal.email };
}
