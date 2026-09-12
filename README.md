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
docs/adr/        accepted architecture decisions
```

Most of the data plane is ported from `swarm-cloud/apps/swarm-gatekeeper`;
[`apps/gateway/PORTED.md`](apps/gateway/PORTED.md) records what came from where, what was
deliberately left behind, and the three bugs the port fixed on the way.

## Getting started

```bash
pnpm install
pnpm verify                  # lint, typecheck, test, build across the TypeScript packages
pnpm gateway:test            # cargo test across the Rust workspace
pnpm e2e                     # end-to-end: needs docker, brings its own Postgres and Garage
```

Per-component notes: [`apps/gateway`](apps/gateway/README.md),
[`apps/api`](apps/api/README.md), [`apps/console`](apps/console/README.md),
[`contracts`](contracts/README.md).

## Status

The S3 data plane serves **internal** buckets end to end: an `aws s3` client authenticates
with a service-account key, is authorized per bucket, and reads and writes real objects in
the built-in engine. Multipart, range GET and presigned URLs work.

The control plane is still a health endpoint — the gateway reads three views it will
publish, and `tests/e2e` stands them up itself in the meantime. `external` and
`external-encrypted` buckets are refused rather than served wrongly, and the console is one
page. The ADR is the source of truth for where it goes next.

Contributing, branching and the pre-PR checklist: [CONTRIBUTING.md](CONTRIBUTING.md).
