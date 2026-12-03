# ADR-001: Confidential S3 — product architecture

- Status: Accepted
- Date: 2026-09-11
- Accepted: 2026-09-11 (PR #1)
- Deciders: anthrax63 (product), CTO agent (architecture)

## Context

The Swarm Cloud marketplace needs a listing for a confidential S3-compatible storage: an
application that runs inside a confidential environment, exposes an ordinary S3 API and a MinIO-like
console, and can keep the actual bytes either inside the environment or on an external
S3-compatible backend — optionally envelope-encrypted so the external provider only ever sees
ciphertext. Access for machine clients is via service accounts (access key / secret key); any
service account can additionally be confined to *confidential callers only* by an embedded
server-side gatekeeper.

Three gatekeeper implementations exist in the organization. The one in
`confidential-router/apps/gatekeeper` is a **client-side forward proxy** (verifies the server
before sending traffic) and is not applicable here. The server-side admission proxy we need exists
in `swarm-cloud/apps/swarm-gatekeeper` (Rust, regorus): a config-driven reverse proxy for S3 and
Docker Registry with full SigV4 verification, caller attestation via an evidence token carried
inside the access key, and per-service-account policies. `swarm-cloud/apps/gatekeeper-proxy`
(TypeScript, mTLS + pull-model evidence with TLS channel binding) is an MVP with a stronger trust
model but weaker engineering (per-request `opa` subprocess).

## Decisions

### 1. Product shape

Three components in this repository, deployed together as one marketplace listing:

- **`gateway`** (Rust) — the S3 data plane: SigV4 authentication, gatekeeper admission, bucket →
  backend routing, encryption layer, streaming proxy.
- **`api`** (control plane) — workspaces, users, back storages, buckets, service accounts,
  policies; owns the PostgreSQL schema. Postgres runs inside the confidential environment and holds
  the encryption keys.
- **`console`** (Next.js) — MinIO-like UI in the `confidential-router` visual style, reusing the
  `@confidential-router/ui` design system (Tailwind 4, shadcn/Radix, dark-by-default).

Helm chart and the marketplace `app.yaml` are authored in `swarm-marketplace-catalog` per its
publishing rules (append-only chart repo, evidence digest from two real deployments).

### 2. Data plane foundation: reuse `swarm-gatekeeper` patterns

The gateway adopts, and where licensing/ownership allows directly ports, these proven pieces from
`swarm-cloud/apps/swarm-gatekeeper`:

- **SigV4 verifier** — header form and presigned-query form (`src/auth/aws_sigv4/`).
- **Access-key envelope** — `access_key = base64(JSON [sa_id, evidence_token?, evidence_source?])`,
  `secret_key = HMAC-SHA256(salt, access_key)`. This gives caller attestation with unmodified S3
  SDKs, which is the hard part of the whole design.
- **Policy engine** — regorus with a fixed built-in policy model plus per-service-account rules as
  data; the declarative `conditions` matcher (`one_of`, `prefix`, `glob`, `tree_match`) is the
  "simple mode" — no Rego authoring required.
- **Re-sign proxy** — strip the caller's signature, rewrite the path, re-sign with backend
  credentials, stream the body.

**Trust model: bearer evidence token, no channel binding — accepted.** The gateway dereferences the
`evidence_token` against the `evidence_source` URL carried in the access key and treats the returned
document as the caller's evidence. Possession of the credential is what proves attestation. The
stronger channel-bound model (pull `/.well-known/swarm-evidence`, bind to the live TLS leaf) is
explicitly out of scope for v1; the policy input shape must not preclude adding it later.

### 3. Bucket modes

Mode is chosen per bucket at creation time, not globally:

- **internal** — always available, no registration needed. Bytes live in the built-in engine.
- **external** — bytes proxied as-is to a registered backend (existing content is usable; the
  backend owner sees plaintext).
- **external-encrypted** — the gateway creates a `__swarm_encrypted/` prefix in the target backend
  bucket and stores only ciphertext and encrypted metadata there. Pre-existing backend content is
  **not** adopted. Decryption is transparent: the client-facing interface stays plain S3.

### 4. Internal engine: Garage

Internal-mode buckets are backed by [Garage](https://garagehq.deuxfleurs.fr/), deployed unmodified
as a sidecar/subchart, fronted exclusively by the gateway (its own S3 port is never exposed).
Note: Garage is AGPL-3.0; we deploy an unmodified upstream image, which keeps our own code out of
AGPL scope. This was accepted with the same reasoning that would have applied to MinIO.

### 5. Encryption design (external-encrypted)

- **Envelope encryption.** Each object gets a random 256-bit DEK; content is encrypted with
  AES-256-GCM in fixed-size chunks (target 4 MiB) so that **range GET** is served by fetching and
  decrypting only the covering chunks. The DEK is wrapped by the bucket KEK.
- **Keys live in Postgres** inside the confidential environment: bucket KEKs (wrapped by an
  app-level master key generated at deployment as a marketplace `generated`+`sensitive` parameter,
  materialized only in a Kubernetes `Secret`), per-object wrapped DEKs in object metadata rows.
- **Object names are encrypted.** Backend keys under `__swarm_encrypted/` are opaque (random UUIDs
  recorded in the metadata index). The object index — names, sizes, chunk map, wrapped DEK — lives
  in Postgres and is the source of truth for `ListObjectsV2` (prefix/delimiter semantics evaluated
  in the index, not on the backend).
- **Consequence (accepted):** an external-encrypted bucket is unreadable without this deployment's
  database and master key. Backup/recovery guidance must ship with the listing; losing the Postgres
  volume or the master key loses the data even though the ciphertext survives on the backend.

### 6. S3 API subset (v1)

In scope: `ListBuckets`, `ListObjectsV2`, `GetObject` (incl. `Range`), `PutObject`, `DeleteObject`,
`DeleteObjects`, `HeadObject`, `HeadBucket`, multipart upload (create/uploadPart/complete/abort),
presigned URLs (GET/PUT). Out of scope for v1: tagging, lifecycle, CORS configuration, bucket
policies (AWS JSON), website hosting, `CopyObject` across encrypted buckets (plain `CopyObject`
within a non-encrypted bucket may land in v1 if cheap).

**Object lock, and the versioning that comes with it, are no longer out of scope** — see
[ADR-002](ADR-002-object-lock.md), which supersedes this paragraph for that family of verbs.
Object lock is served as WORM retention over current objects rather than over stored versions: a
lock-enabled bucket presents itself as a versioned bucket holding exactly one version per key, so
`GetBucketVersioning`, `ListObjectVersions`, `?object-lock`, `?retention`, `?legal-hold` and
`versionId` are all in scope with the semantics, errors and limitations ADR-002 fixes. Bucket
versioning as a thing a client can switch on is not in scope, and `PutBucketVersioning` is
accepted only where it asks for the state the bucket is already in. Full S3 versioning — multiple
stored versions and delete markers — remains a separate epic (ADR-002, *Alternatives considered*).

**Payload signing.** All four `x-amz-content-sha256` modes an SDK can use are in scope for v1, on
every bucket mode: a full-payload hash, `UNSIGNED-PAYLOAD`, `STREAMING-UNSIGNED-PAYLOAD-TRAILER`,
and signed `aws-chunked` (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`, with or without trailing headers).
The last is the AWS Java SDK's default `PutObject` mode over plain HTTP and cannot be forwarded
through the re-sign path — its chunk signatures chain from the caller's seed signature — so the
gateway verifies the chunk chain with the caller's key and forwards the decoded payload; an
**external-encrypted** bucket runs the same verification and seals that payload instead. Nothing is
committed before the chain has verified to its end, in either path: the gateway withholds the last
decoded byte until it has, which on an encrypted bucket leaves the backend's write short of a whole
sealed chunk and so stops the index row that would make the object visible. An *empty* payload has no
byte to withhold, so its chain is run up front instead, before anything is written. The one refusal
left is a *presigned* request declaring signed chunks, because AWS roots no chunk chain in a
query-string signature. (SUP-125, SUP-129; `apps/gateway/README.md` has the table.)

### 7. Tenancy and roles

- **Workspaces** are the tenancy unit. Users belong to a workspace with role **admin** or **user**.
- **Back storages** (external S3 endpoints + credentials) are registered per workspace by an
  **admin**; **users** can only select from the registered list when creating a bucket. Backend
  credentials are stored encrypted in Postgres and never surface in the console after entry.
- **Service accounts** are created per workspace, hold an access/secret key pair, and are granted
  access to specific buckets (read / write / delete / list per bucket).
- The deployment's first admin and first workspace are bootstrapped from the marketplace consumer:
  admin email = `consumer.user.email`, first sign-in via a `generated`+`sensitive` bootstrap token
  surfaced as a `type: secret` output (the `confidential-router` listing pattern). Console auth is
  password-based; no SMTP dependency.

### 8. Embedded gatekeeper (caller confinement)

- Confinement binds to the **service account**, not the bucket. Different SAs of the same bucket may
  have different confinement.
- **Default: no confinement.** A service account with no policy admits any client — behavior of an
  ordinary S3. Evidence checking activates only when a restriction is explicitly configured.
- Two configuration modes in the console:
  - **Simple** — the user pastes one or more expected evidence digests (typically copied from a
    marketplace listing, but any digest works: callers need not come from the marketplace). The
    console generates the declarative `conditions` rule (`evidenceDigest one_of [...]`) itself.
  - **Advanced** — a full Rego policy against the documented `input` (service account, action,
    object, dereferenced evidence document). The simple mode is stored as data, so switching modes
    never requires recompiling anything per tenant.
- Where evidence comes from is the caller's problem by design: the credential's embedded
  `evidence_source` URL is dereferenced by the gateway; the resulting document is matched against
  the policy. Deny on fetch failure whenever a confinement policy is set.
- That URL being caller-supplied makes the fetch an SSRF surface, so what the gateway will dial is
  bounded (SUP-127): public HTTPS only, no source resolving into the deployment's own network
  (loopback, link-local — the cloud metadata service — private or CGNAT), no credentials in the
  URL, no redirects followed. An operator may name an explicit `evidence.allowed_hosts` allowlist,
  which is the stricter posture and the way to permit an evidence service that really is on an
  internal address. A refused source is a fetch failure and takes the rule above: denied for a
  confined account, ignored for an unconfined one.
- The same caller also chooses what comes back, so the response body is capped at
  `evidence.max_body_bytes` (SUP-134), enforced as the body streams rather than after it is
  buffered — otherwise one request holds gateway memory and a connection until the fetch timeout.
  An oversized response is a fetch failure like any other.

### 9. Repository conventions

Default working branch `develop`; `feature/<JIRA-KEY>-<short-desc>` branches (`bugfix/` for
fixes); PRs into `develop`, squash-merged, with the Jira key in the title; `main` is
release-only. English for code, commits, and docs. No pushes to `main` outside release merges.
Details in [CONTRIBUTING.md](../../CONTRIBUTING.md).

## Open questions (tracked in the issue tree, not blockers for the skeleton)

1. Port-vs-copy mechanics of the `swarm-gatekeeper` Rust modules (both repos are Super-Protocol
   private; straight copy with provenance notes is the default).
2. Whether SA→bucket grants need prefix-level scoping in v1 or bucket-level is enough.
3. Storage quota surfacing: `resources.min.storage` covers Garage + Postgres; whether the listing
   exposes internal capacity as a deploy-time parameter.
4. Evidence document caching TTL / revocation semantics for confined SAs.
