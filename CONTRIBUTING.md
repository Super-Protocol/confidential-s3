# Contributing

## Branches

`develop` is the working branch and the default. `main` is release-only.

| Kind of work | Branch |
| --- | --- |
| Feature, refactor, docs | `feature/<JIRA-KEY>-<short-desc>` |
| Bug fix | `bugfix/<JIRA-KEY>-<short-desc>` |

Branch off `develop`, open the PR into `develop`, squash-merge. Put the Jira key in the
PR title. Nothing lands on `main` outside a release merge, and nothing is force-pushed to
either.

English everywhere: code, comments, commits, PR descriptions, documentation.

## Before you open a PR

```bash
pnpm install
pnpm verify                                   # lint, typecheck, build, test
cargo fmt --all --manifest-path apps/gateway/Cargo.toml -- --check
pnpm gateway:lint                             # clippy, warnings are errors
pnpm gateway:test
pnpm e2e                                      # data plane end to end; needs docker
```

`pnpm gateway:test` skips the control-plane store's PostgreSQL tests unless
`GATEWAY_TEST_DATABASE_URL` points at a database. CI always sets it, so a change that only
passes without one still fails there — run them before you push:

```bash
docker run --rm -d -p 5432:5432 -e POSTGRES_PASSWORD=postgres postgres:17-alpine
GATEWAY_TEST_DATABASE_URL=postgres://postgres:postgres@localhost/postgres pnpm gateway:test
```

CI runs exactly this. A PR describes what changed and why, and its **Test plan** lists
every test added — or says plainly why the change needed none.

## Layout

```
apps/gateway     Rust workspace — the S3 data plane
apps/api         NestJS control plane; owns the PostgreSQL schema
apps/console     Next.js console, on the @confidential-router/ui design system
libs/ui          that design system, vendored — see its README before editing
contracts/       formats shared across languages: Rego model, JSON schemas, test vectors
tests/e2e        the AWS SDK against the real gateway, two Garages and PostgreSQL
tests/images     the three published container images, as a stack
tests/stand      the Object Lock acceptance run, with the real `aws` and `mc`,
                 against a deployment that is already up — plus its dress rehearsal
deploy/          what a deployment needs and the source tree does not
docs/adr/        accepted architecture decisions
docs/contracts/  interfaces between components that are not code: the schema the
                 gateway reads, sealed-value formats
```

## Things that need a decision, not just a PR

- **Anything in `contracts/`** is a cross-component change by definition. Update the
  schema, the TypeScript types and the Rego together, run both test suites, and say in
  the PR which components have to be redeployed together.
- **The ported gateway modules.** `apps/gateway/PORTED.md` records where they came from
  and how they differ. When you pull a fix across from `swarm-gatekeeper`, do it as its
  own commit naming the upstream commit — not folded into unrelated work.
- **`libs/ui`.** Vendored from `confidential-router`. Sync it; don't refactor it in
  place. Its README says why.
- **ADR-001.** It is the source of truth for the architecture. A change that contradicts
  it needs the ADR amended in the same PR, not a comment explaining the divergence.

## Commits

Conventional commits, with the Jira key in the body or the subject:

```
feat(gateway): verify presigned URLs (SUP-117)
fix(api): reject a bucket name that is already taken (SUP-123)
```
