/**
 * What this deployment tells its users about itself.
 *
 * Read on the server and rendered into the page — never exposed as a `NEXT_PUBLIC_`
 * variable, which would bake it into the client bundle at build time and make one image
 * unusable across two deployments.
 */
export function publicS3Endpoint(): string | null {
  return process.env.S3_PUBLIC_ENDPOINT?.trim() || null;
}
