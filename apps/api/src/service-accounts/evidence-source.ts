import { BadRequestException } from '@nestjs/common';

/** The placeholder the gateway substitutes the token into, if the template has one. */
export const TOKEN_PLACEHOLDER = '{token}';

/**
 * Check the `evidence_source` a caller wants baked into an access-key envelope.
 *
 * This is a shape check, not a security boundary. The gateway is what dereferences the
 * URL, so the rules that matter — which hosts it may reach, what it may do with a
 * redirect — belong there and are SUP-127's subject. What is worth catching *here* is a
 * URL that could never work: the envelope is sealed by the secret derived from it, so a
 * typo cannot be corrected afterwards, only re-minted, and the caller would otherwise
 * learn about it as an unexplained 403 from the data plane.
 *
 * The template may carry `{token}` anywhere in it; the gateway substitutes there, and
 * appends the token as a path segment when it does not (`HttpEvidenceClient::build_url`).
 * The placeholder is replaced before parsing, because a braces-in-the-host template
 * would otherwise parse as something quite different from what it dereferences to.
 */
export function assertEvidenceSource(source: string): void {
  const probe = source.split(TOKEN_PLACEHOLDER).join('token');

  let url: URL;
  try {
    url = new URL(probe);
  } catch {
    throw new BadRequestException(
      `evidenceSource must be an absolute http(s) URL, optionally containing ${TOKEN_PLACEHOLDER}`,
    );
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new BadRequestException(`evidenceSource must use http or https, got ${url.protocol.replace(':', '')}`);
  }
}
