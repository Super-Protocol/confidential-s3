import 'server-only';

import { redirect } from 'next/navigation';
import { ApiError } from './api-error';
import { type ConsoleSession, clearSession, readSession } from './session';

export { ApiError };

/**
 * Where the control plane is, from inside the cluster. Server-side only — it is never
 * sent to the browser, which talks to this console and nothing else.
 */
const API_BASE_URL = process.env.API_BASE_URL ?? 'http://localhost:3000/api';

export type ApiRequest = {
  method?: string;
  body?: unknown;
  /** Server components read; actions and forms write and revalidate themselves. */
  cache?: RequestCache;
};

/**
 * Call the control plane as the current session.
 *
 * Every call goes through here so there is one place that attaches the token, one place
 * that turns a failure into a message, and one place that knows a 401 means the session
 * is over rather than that this particular request was unlucky.
 */
export async function api<T>(path: string, request: ApiRequest = {}, session?: ConsoleSession): Promise<T> {
  const current = session ?? (await readSession());
  if (!current) redirect('/login');

  const response = await fetch(`${API_BASE_URL}${path}`, {
    method: request.method ?? 'GET',
    headers: {
      Authorization: `Bearer ${current.token}`,
      ...(request.body === undefined ? {} : { 'Content-Type': 'application/json' }),
    },
    body: request.body === undefined ? undefined : JSON.stringify(request.body),
    cache: request.cache ?? 'no-store',
  });

  if (response.status === 401) {
    await clearSession();
    redirect('/login');
  }

  if (!response.ok) {
    throw await failureOf(response);
  }

  // A `204`, and also a `200` whose body is empty — a Nest handler that resolves to
  // `null` sends one, and `json()` on it throws a parse error that looks like a failure
  // of the request rather than of the parse.
  const body = response.status === 204 ? '' : await response.text();
  return body === '' ? (undefined as T) : (JSON.parse(body) as T);
}

/** The same call without a session — the two endpoints that exist before there is one. */
export async function apiPublic<T>(path: string, body: unknown): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    cache: 'no-store',
  });

  if (!response.ok) {
    throw await failureOf(response);
  }
  return (await response.json()) as T;
}

/**
 * A request whose body is bytes rather than JSON: an object upload or download.
 *
 * The raw `Response` comes back so the route handler that called this can stream it on
 * to the browser — the console never holds a whole object in memory, in either
 * direction. `duplex: 'half'` is required by undici whenever the body is a stream.
 */
export async function apiRaw(
  path: string,
  init: { method: string; body?: BodyInit | null; contentType?: string },
  session: ConsoleSession,
): Promise<Response> {
  return fetch(`${API_BASE_URL}${path}`, {
    method: init.method,
    headers: {
      Authorization: `Bearer ${session.token}`,
      ...(init.contentType ? { 'Content-Type': init.contentType } : {}),
    },
    body: init.body,
    cache: 'no-store',
    duplex: 'half',
  } as RequestInit & { duplex: 'half' });
}

/** Redirect to sign-in unless there is a session; returns it when there is. */
export async function requireSession(): Promise<ConsoleSession> {
  const session = await readSession();
  if (!session) redirect('/login');
  return session;
}

/**
 * Nest's exception filter answers `{ message: string | string[] }`. Validation failures
 * arrive as the array — every broken rule at once — and the console shows them all
 * rather than picking one.
 *
 * A handful of failures also carry a `reason` (`ApiErrorReason`), which is how a screen
 * decides to render something other than the message — see the bucket page and
 * `GATEWAY_SYNC_PENDING`.
 */
async function failureOf(response: Response): Promise<ApiError> {
  try {
    const body = await response.json();
    const message = body?.message;
    const reason = typeof body?.reason === 'string' ? body.reason : undefined;
    if (Array.isArray(message)) return new ApiError(response.status, message.join('; '), reason);
    if (typeof message === 'string') return new ApiError(response.status, message, reason);
  } catch {
    // A non-JSON body means the failure came from somewhere other than the API.
  }
  return new ApiError(response.status, `The request failed (${response.status}).`);
}
