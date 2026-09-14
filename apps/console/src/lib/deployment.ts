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

/**
 * The evidence service a caller in this cloud attests against, pre-filled into the
 * attested-credential form.
 *
 * A default rather than a fixed value: the URL ends up inside the access-key envelope
 * and the gateway dereferences whatever it finds there, so a caller attesting somewhere
 * else is a legitimate case — the form lets it be edited, and shows what will be minted.
 */
export function defaultEvidenceSource(): string | null {
  return process.env.EVIDENCE_SOURCE_URL?.trim() || null;
}
