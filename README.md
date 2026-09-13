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

Architecture and all accepted decisions: [docs/adr/ADR-001-architecture.md](docs/adr/ADR-001-architecture.md).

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

## Status

The S3 data plane serves **internal** buckets end to end: an `aws s3` client authenticates
with a service-account key, is authorized per bucket, and reads and writes real objects in
the built-in engine. Multipart, range GET and presigned URLs work.

The control plane owns the schema, bootstraps its first admin from the deployment's
parameters, and serves workspaces, members, back storages, buckets and service accounts.
The console covers all of it: first sign-in with the bootstrap token, buckets and a file
browser, access keys with their grants, back storages, members and settings.

A service account can be confined to attested callers (ADR-001 §8), in either mode: paste
the evidence digests you expect, or write Rego against
[the documented `input`](docs/contracts/policy-input.md). Unconfined is the default and
means an ordinary S3 credential.

What is left is the listing itself — the Helm chart, the marketplace app and the stand
deployment. The ADR is the source of truth for where it goes next.

Contributing, branching and the pre-PR checklist: [CONTRIBUTING.md](CONTRIBUTING.md).
