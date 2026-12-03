# Confidential S3

Confidential S3-compatible object storage for the Swarm Cloud marketplace. Runs inside a
confidential environment and exposes a plain S3 interface; behind it, a bucket lives in one of
three modes:

- **internal** — stored in the built-in engine, never leaves the confidential environment;
- **external** — proxied to a user-registered S3-compatible backend as-is, no encryption;
- **external-encrypted** — stored on an external backend under `__swarm_encrypted/`, envelope-encrypted
  with keys that never leave the confidential environment; decrypted transparently for clients.

An embedded gatekeeper can confine any service account to confidential (attested) callers only —
by a pasted evidence digest or a full Rego policy. By default a service account behaves like plain
S3: any client is admitted.

Buckets can also be created with **Object Lock** on: WORM retention and legal hold, enforced
by the gateway and nowhere else — [docs/object-lock.md](docs/object-lock.md) says what that
guarantees on each mode and what it does not.

Architecture and all accepted decisions:
[docs/adr/ADR-001-architecture.md](docs/adr/ADR-001-architecture.md) and
[docs/adr/ADR-002-object-lock.md](docs/adr/ADR-002-object-lock.md).

## Layout

```
apps/gateway     Rust workspace — the S3 data plane: SigV4, gatekeeper admission,
                 bucket routing, streaming re-sign proxy
apps/api         NestJS control plane — workspaces, users, back storages, buckets,
                 service accounts, policies; owns the PostgreSQL schema
apps/console     Next.js console on the @confidential-router/ui design system
libs/ui          that design system, vendored from confidential-router
contracts/       what more than one component has to agree on: the Rego admission
                 model, JSON schemas, cross-language test vectors
tests/e2e        the AWS SDK against the real gateway, a real Garage and a real
                 PostgreSQL — no stubs anywhere in the path
tests/console-e2e  Playwright against the console with the whole deployment behind
                 it: gateway, control plane, Garage, PostgreSQL
tests/images     the three published images, brought up together and driven — the
                 half the suites above cannot cover
tests/stand      the Object Lock acceptance run, with the real `aws` and `mc`, against
                 a deployment that is already up — the stand included
deploy/          what a deployment needs and the source tree does not: the engine
                 bootstrap the marketplace chart runs as a Job
docs/            the product documentation: what Object Lock guarantees and what it
                 does not (`docs/object-lock.md`)
docs/adr/        accepted architecture decisions
docs/contracts/  the interfaces two components have to agree on, written out:
                 control-plane state, and the policy `input` a tenant writes Rego against
```

Most of the data plane is ported from `swarm-cloud/apps/swarm-gatekeeper`;
[`apps/gateway/PORTED.md`](apps/gateway/PORTED.md) records what came from where, what was
deliberately left behind, and the bugs the port fixed on the way.

## Getting started

```bash
pnpm install
pnpm verify                  # lint, typecheck, test, build across the TypeScript packages
pnpm gateway:test            # cargo test across the Rust workspace
pnpm e2e                     # data plane end-to-end: needs docker, brings its own Postgres and Garage
pnpm console:e2e             # console end-to-end: the above plus the control plane, the console and a browser
```

Per-component notes: [`apps/gateway`](apps/gateway/README.md),
[`apps/api`](apps/api/README.md), [`apps/console`](apps/console/README.md),
[`contracts`](contracts/README.md).

## Images

Three, published to GitHub Container Registry by
[`.github/workflows/release-images.yml`](.github/workflows/release-images.yml) on every push
to `develop` and `main` and on a `v*` tag:

```
ghcr.io/super-protocol/confidential-s3/gateway    apps/gateway,  gateway.dockerfile
ghcr.io/super-protocol/confidential-s3/api        apps/api,      api.dockerfile
ghcr.io/super-protocol/confidential-s3/console    apps/console,  console.dockerfile
```

Build them all from the repository root — the whole workspace is the build context, because
the gateway compiles `contracts/` in and the two Node images resolve a pnpm workspace:

```bash
docker buildx bake --load                # all three, or one: `bake gateway --load`
./tests/images/run.sh                    # the three of them, as a stack
IMAGE_TAG=build42 ./tests/images/run.sh  # against what CI published under that tag
```

A marketplace listing pins these **by digest**, never by tag: a deployment publishes signed
evidence of what it is running, and a moving tag would leave the manifests — and the attested
digest — unchanged while the software behind them was replaced. Each release run prints the
digest it published in its summary; that is what
[`swarm-marketplace-catalog`](https://github.com/Super-Protocol/swarm-marketplace-catalog)
copies into `apps/confidential-s3/app.yaml`.

Neither Node image takes build configuration. The console reads `API_BASE_URL` and
`S3_PUBLIC_ENDPOINT` from its environment on every request, so **one published digest serves
any hostname** — which is what lets a listing pin the image and still let the customer choose
their own address at deploy time.

## Status

The S3 data plane serves **all three bucket modes** end to end: an `aws s3` client
authenticates with a service-account key, is authorized per bucket, and reads and writes
real objects — in the built-in engine, straight through to a registered backend, or sealed
into one under keys that never leave the deployment. Multipart, range GET, presigned URLs
and signed `aws-chunked` uploads work on each. `CopyObject` is the one verb of the v1 subset
that is not there; `apps/gateway/README.md` § *Not here yet* is the full list.

**Object Lock** (ADR-002) ships: WORM retention in `GOVERNANCE` and `COMPLIANCE` modes,
legal hold, a governance bypass behind its own grant, and the single-version presentation
that makes `mc` and backup software treat a locked bucket as the versioned bucket AWS
requires. Enforcement is the gateway's and nobody else's — the lock records live in this
deployment's database and the upload-time headers are never forwarded to a backend. What it
guarantees, and the three limitations it publishes, are in
[docs/object-lock.md](docs/object-lock.md).

The control plane owns the schema, bootstraps its first admin from the deployment's
parameters, and serves workspaces, members, back storages, buckets and service accounts.
The console covers all of it: first sign-in with the bootstrap token, buckets and a file
browser, access keys with their grants, lock settings at bucket creation, per-object
retention and legal hold, back storages, members and settings.

A service account can be confined to attested callers (ADR-001 §8), in either mode: paste
the evidence digests you expect, or write Rego against
[the documented `input`](docs/contracts/policy-input.md). Unconfined is the default and
means an ordinary S3 credential.

The three images are published and are a stack: `tests/images/run.sh` brings them up with a
PostgreSQL and a Garage, bootstraps the engine the way the deployment does, signs in as the
administrator the parameters seeded, and puts and gets an object through the gateway.
`tests/stand/object-lock.sh` is the other half — the Object Lock acceptance run against a
deployment that is already up, including a published one.

The Helm chart and the marketplace listing live in
[`swarm-marketplace-catalog`](https://github.com/Super-Protocol/swarm-marketplace-catalog);
the ADRs are the source of truth for where the rest goes next.

Contributing, branching and the pre-PR checklist: [CONTRIBUTING.md](CONTRIBUTING.md).
