/**
 * A failure the control plane described.
 *
 * Its own module, with no server-only imports, because client components need to tell a
 * message that is safe to render from one that is not — and importing the API client to
 * get the class would drag `next/headers` into the browser bundle.
 */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}
