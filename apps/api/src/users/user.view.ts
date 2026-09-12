import type { User, UserRole, UserStatus } from '../db/entities';

/** A user as the API returns it — no password hash, no token digest, ever. */
export type UserView = {
  id: string;
  email: string;
  role: UserRole;
  status: UserStatus;
  workspaceId: string;
  createdAt: Date;
};

export function toUserView(user: User): UserView {
  return {
    id: user.id,
    email: user.email,
    role: user.role,
    status: user.status,
    workspaceId: user.workspaceId,
    createdAt: user.createdAt,
  };
}

/** What an admin gets back when a user is created or re-invited: the token, shown once. */
export type InviteView = { user: UserView; inviteToken: string; expiresAt: Date };
