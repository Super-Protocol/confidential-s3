# `@confidential-s3/api`

Control plane: workspaces, users, back storages, buckets, service accounts and policies.
It owns the PostgreSQL schema, and — because Postgres runs inside the confidential
environment — the encryption keys (ADR-001 §5).

Stage 1 is the shell: health endpoints and nothing else. Resources land module by module
with their migrations.

```bash
pnpm --filter @confidential-s3/api test
pnpm --filter @confidential-s3/api build && pnpm --filter @confidential-s3/api start
```
