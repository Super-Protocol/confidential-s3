# `@confidential-s3/console`

The MinIO-like console: buckets, objects, back storages, service accounts and their
confinement policies. Built on `@confidential-router/ui` (Tailwind 4, shadcn/Radix,
dark by default), vendored into `libs/ui` — see that package's README for how it is
kept in step with its upstream.

Stage 1 is the shell: one page, the design system wired up, and the bucket-mode
vocabulary of ADR-001 §3 on screen so later work has something to grow from.

```bash
pnpm --filter @confidential-s3/console dev
pnpm --filter @confidential-s3/console test
```
