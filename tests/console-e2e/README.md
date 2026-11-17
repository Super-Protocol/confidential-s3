# `@confidential-s3/console-e2e`

Playwright against the console, with the whole deployment behind it: a real PostgreSQL, a
real Garage, the real gateway binary, the real control plane, and the standalone Next
server the chart will run.

```bash
./tests/console-e2e/run.sh                  # everything, then tear it down
./tests/console-e2e/run.sh objects.spec.ts  # one file
E2E_KEEP=1 ./tests/console-e2e/run.sh       # leave the stack up afterwards
PLAYWRIGHT_VIDEO=on ./tests/console-e2e/run.sh   # record every case, not just failures
```

Requires docker (with compose), a Rust toolchain, pnpm and Playwright's browser
(`pnpm --filter @confidential-s3/console-e2e exec playwright install chromium`).

## Why it exists in this shape

`tests/e2e` drives the data plane with the AWS SDK and seeds
`apps/gateway/tests/fixtures/control-plane-contract.sql` — a standalone copy of the three
views the gateway reads. That makes it fast and independent, and it also means neither
side notices when the control plane's real schema and the gateway's queries drift apart.
This suite is the first thing to run both halves against one database; the first time it
did, it found `gateway_buckets` missing two columns the gateway selects, which was a 503
for every S3 request in a real deployment (`1773600000001-GatewayBucketsColumns`).

So: nothing here is stubbed, and the bring-up is deliberately the deployment's own order
— control plane first, because it owns the schema and runs the migrations the gateway's
views come from.

## Layout

- `run.sh` — the bring-up. Ports are high and fixed so this suite and `tests/e2e` keep out
  of each other's way; logs land in `logs/` and are printed on failure. The one thing they
  cannot both hold at once is the stand-in evidence service's `59120` (below).
- `bootstrap.setup.ts` — redeems the deployment's bootstrap token through the UI and saves
  the session every other spec runs with. It is the suite's setup because it is also the
  only way into a fresh deployment: if it fails, nothing else can run, which is exactly
  what a marketplace consumer would experience.
- `fixtures.ts` — the shared session, and `uniqueName` — every case shares one deployment
  and a bucket name is unique across the whole of it, so fixed names would make the second
  run fail for a reason that has nothing to do with the code.
- `gateway.console-e2e.yaml` — the gateway's config. Its `evidence:` block relaxes the
  SSRF guard for the one loopback host the stand-in attestation service listens on, and
  **has to stay in step with `tests/e2e/gateway.e2e.yaml`**: the two suites share
  `tests/support/evidence-service.ts`, so a change to the evidence posture that lands in
  only one config turns the other suite red. That is exactly how SUP-127 left this suite
  broken on `develop` until SUP-137 — the guard was doing its job, and only the data
  plane's config had been told about the stand-in.

One worker, serially: one deployment, one workspace, one bucket namespace.
