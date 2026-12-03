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
    /**
     * The control plane's machine-readable reason, where it sent one
     * (`ApiErrorReason` in `@confidential-s3/contracts`). Present only for the few
     * failures the console renders as their own screen rather than as a message, so
     * that which screen appears does not depend on the wording of a sentence.
     */
    readonly reason?: string,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}
