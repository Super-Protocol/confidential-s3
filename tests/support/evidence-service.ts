/**
 * A stand-in attestation service, shared by the two confinement suites — the data
 * plane's (`tests/e2e`) and the console's (`tests/console-e2e`).
 *
 * In a real deployment this is whatever the caller's environment offers: the gateway
 * dereferences the `evidence_token` from the access-key envelope against the
 * `evidence_source` URL the same envelope carries, and treats the JSON it gets back as
 * the caller's evidence (ADR-001 §2). Nothing about the document's shape is the
 * gateway's business, so a handful of canned tokens is a faithful stand-in.
 *
 * Bound to 127.0.0.1 on a fixed port: the gateway under test runs on the host, and the URL
 * travels inside the credential rather than through any configuration — so neither suite
 * needs a service started for it by its `run.sh`. The port is fixed rather than ephemeral
 * because the gateway's SSRF guard (SUP-127) refuses a loopback evidence source unless the
 * deployment names it, and a config file cannot name a port chosen at runtime. The cost is
 * one stand-in per host — two suites cannot run theirs at once, and the `listen` below
 * fails loudly rather than quietly reusing someone else's. Pass an explicit port if a
 * suite ever needs its own.
 */

import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';

/**
 * The port this service listens on. Fixed, because `tests/e2e/gateway.e2e.yaml` names it
 * in `evidence.allowed_hosts` — the guard admits `127.0.0.1` on this port and no other,
 * which is what makes `a source pointing elsewhere on loopback` a testable refusal.
 */
export const EVIDENCE_PORT = 59120;

/** Tokens this service knows, and the document each dereferences to. */
export const TOKENS = {
  /** Matches the digest every confined account in `seed.sql` expects. */
  matching: 'tok-matching',
  /** A well-formed document naming a digest no policy names. */
  impostor: 'tok-impostor',
  /** The same expected digest, in the shape a real Swarm cloud serves. */
  cloudMatching: 'tok-cloud-matching',
  /** The Swarm cloud shape, naming a digest no policy names. */
  cloudImpostor: 'tok-cloud-impostor',
  /** Unknown to the service: a revoked or expired token, answered 404. */
  unknown: 'tok-unknown',
};

/**
 * The document a Super Protocol cloud's evidence service answers with.
 *
 * `swarm-cloud-api`'s `EvidenceResponse` (`/v1/evidence/:token`): the namespace and its
 * container images, and a `clusterSpace` object carrying the digest one level down
 * rather than at the top. Both shapes are documents the gateway really receives, which
 * is why a simple-mode policy has to match either (SUP-133).
 */
const cloudDocument = (digest: string): Record<string, unknown> => ({
  namespace: { name: 'cs-e2e', containerImages: ['ghcr.io/super-protocol/confidential-s3-api@sha256:aa'] },
  clusterSpace: {
    id: 'cs-e2e',
    namespace: 'cs-e2e',
    evidenceReportJson: null,
    evidenceDigest: digest,
    evidenceJws: 'eyJhbGciOiJFUzI1NiJ9.e30.sig',
  },
});

const DOCUMENTS: Record<string, Record<string, unknown>> = {
  [TOKENS.matching]: { evidenceDigest: 'sha256:9f2c4e1a', tcbStatus: 'UpToDate' },
  [TOKENS.impostor]: { evidenceDigest: 'sha256:impostor', tcbStatus: 'UpToDate' },
  [TOKENS.cloudMatching]: cloudDocument('sha256:9f2c4e1a'),
  [TOKENS.cloudImpostor]: cloudDocument('sha256:impostor'),
};

/**
 * Start the service. Returns the `{token}` URL template to put in an access key, a
 * counter of how many documents it has actually served, and a `close`.
 */
export type EvidenceService = {
  /** The `{token}` URL template that goes into an access key's `evidence_source`. */
  source: string;
  /** How many documents the gateway has actually fetched — the cache's witness. */
  servedCount: () => number;
  close: () => Promise<void>;
};

export async function startEvidenceService(port: number = EVIDENCE_PORT): Promise<EvidenceService> {
  let served = 0;

  const server = createServer((request, response) => {
    const token = decodeURIComponent((request.url ?? '').split('/').pop() ?? '');
    const document = DOCUMENTS[token];

    if (!document) {
      response.writeHead(404, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ error: 'no such evidence token' }));
      return;
    }

    served += 1;
    response.writeHead(200, { 'content-type': 'application/json' });
    response.end(JSON.stringify(document));
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });
  const { port: bound } = server.address() as AddressInfo;

  return {
    source: `http://127.0.0.1:${bound}/evidence/{token}`,
    servedCount: () => served,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
      }),
  };
}
