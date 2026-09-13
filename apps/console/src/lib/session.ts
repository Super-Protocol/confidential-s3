import 'server-only';

import { cookies } from 'next/headers';
import type { Session, UserRole } from './types';

/**
 * The session lives in an httpOnly cookie and is read only on the server.
 *
 * The control plane authenticates with a bearer token, and the obvious thing — keeping
 * that token in the browser and calling the API from React — would put a credential
 * good for the whole workspace inside reach of any script on the page. Instead the
 * token never leaves the console's server: pages render server-side with it, and the
 * browser gets HTML.
 */
const COOKIE_NAME = 'cs3_session';

export type ConsoleSession = {
  token: string;
  user: { id: string; email: string; role: UserRole; workspaceId: string };
};

export async function readSession(): Promise<ConsoleSession | null> {
  const cookie = (await cookies()).get(COOKIE_NAME)?.value;
  if (!cookie) return null;

  const claims = decodeClaims(cookie);
  return claims ? { token: cookie, user: claims } : null;
}

export async function writeSession(session: Session): Promise<void> {
  (await cookies()).set(COOKIE_NAME, session.accessToken, {
    httpOnly: true,
    sameSite: 'lax',
    // Not `secure` unconditionally: a marketplace deployment is behind TLS, but a
    // developer's `next start` on localhost is not, and a cookie the browser refuses to
    // store is a sign-in loop with no error message.
    secure: process.env.NODE_ENV === 'production',
    path: '/',
    maxAge: session.expiresIn,
  });
}

export async function clearSession(): Promise<void> {
  (await cookies()).delete(COOKIE_NAME);
}

/**
 * Read the claims out of the session token without verifying it.
 *
 * Verification belongs to the control plane, which checks the signature on every
 * request; this is only how the console knows whose name to put in the corner and
 * whether to draw the admin sections. A forged cookie changes what is rendered and
 * nothing else — every action behind it is authorized again by the API.
 */
export function decodeClaims(token: string): ConsoleSession['user'] | null {
  const payload = token.split('.')[1];
  if (!payload) return null;

  try {
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (typeof claims?.sub !== 'string' || typeof claims?.wsp !== 'string') return null;
    if (claims.role !== 'admin' && claims.role !== 'user') return null;

    return { id: claims.sub, workspaceId: claims.wsp, role: claims.role, email: String(claims.email ?? '') };
  } catch {
    return null;
  }
}
