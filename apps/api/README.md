# `@confidential-s3/api`

Control plane: workspaces, users, back storages, buckets, service accounts and policies.
It owns the PostgreSQL schema, and — because Postgres runs inside the confidential
environment — the encryption keys (ADR-001 §5).

How the gateway reads that schema is a decision with its own document:
[`docs/contracts/control-plane-state.md`](../../docs/contracts/control-plane-state.md).
Short version: directly, through three read-only views, with `LISTEN`/`NOTIFY` for cache
invalidation and no Redis mirror.

## Running it

```bash
pnpm --filter @confidential-s3/contracts build   # the api requires it at runtime
pnpm --filter @confidential-s3/api build
DATABASE_URL=postgres://… MASTER_KEY=… BOOTSTRAP_ADMIN_EMAIL=… BOOTSTRAP_TOKEN=… \
  pnpm --filter @confidential-s3/api start
```

Migrations run on boot. `pnpm --filter @confidential-s3/api migration:run` applies them
by hand against a built `dist`.

### Configuration

| Variable | Required | Default | Meaning |
| --- | --- | --- | --- |
| `DATABASE_URL` | yes | — | PostgreSQL connection string |
| `MASTER_KEY` | yes | — | 32 bytes, hex or base64. Seals credentials and KEKs, and derives the session key. A marketplace `generated` + `sensitive` parameter |
| `BOOTSTRAP_ADMIN_EMAIL` | yes | — | The first admin: `consumer.user.email` |
| `BOOTSTRAP_TOKEN` | yes | — | One-time token for first sign-in; surfaced as a `type: secret` output |
| `BOOTSTRAP_WORKSPACE_NAME` | no | `Default` | Name of the workspace created at bootstrap |
| `BOOTSTRAP_TOKEN_TTL_HOURS` | no | `720` | Redeploying with a new token re-arms it, so an expiry is recoverable |
| `INVITE_TOKEN_TTL_HOURS` | no | `168` | Lifetime of a user invite token |
| `SESSION_TTL_HOURS` | no | `12` | Session token lifetime |
| `PORT` | no | `3000` | |
| `DB_RUN_MIGRATIONS` | no | `true` | Set false when something else owns the schema |
| `GATEWAY_S3_ENDPOINT` | no | — | The S3 data plane, as the control plane reaches it in the cluster. Without it the console's file browser answers 503 and everything else works |
| `GATEWAY_S3_REGION` | no | `us-east-1` | The region the control plane signs with. Any value works — the gateway takes the region from the request's own credential scope |
| `GATEWAY_CACHE_TTL_SECONDS` | no | `5` | The gateway's own `cache_ttl_seconds`, mirrored. How long a write made here can still be invisible to the data plane, and so how long an `AccessDenied` on a just-created bucket is reported as "still being provisioned" rather than as a refusal. Keep it in step with the chart's `gateway.cacheTtlSeconds` |

Validation is fail-fast: a 16-byte "master key" or a missing admin address stops the
process at startup rather than surfacing later as a request failure.

## Bootstrap

There is no SMTP dependency (ADR-001 §7), so one-time tokens stand in for email. On
every boot the service idempotently ensures the workspace and the admin exist, with
`BOOTSTRAP_TOKEN` armed — unless the admin is already active, in which case it does
nothing at all. That last part is the point: if it re-armed unconditionally, the
deploy-time token would be a standing password reset for anyone who can read the
deployment's parameters.

First sign-in is `POST /api/auth/redeem` with the address, the token and a chosen
password. The same endpoint redeems the invite token issued for every other user.

## Known property: sessions are stateless until they expire

A session is a signed JWT carrying the user's id, workspace and role, and nothing reads
the database to check it. That means **disabling a user, demoting them, resetting their
password or re-inviting them does not end a session that is already open** — the old
token keeps working, with its old role, until `SESSION_TTL_HOURS` runs out (default 12).
`RolesGuard` trusts the `role` claim in the token, not the row.

This is a deliberate stage-2 trade-off: the alternative is a database read on every
request, which is the cost the stateless design exists to avoid. It is written down
because it is the kind of property that is invisible until it matters — an admin who
disables an account expects the account to be off.

Until it is revisited:

- lower `SESSION_TTL_HOURS` where a tenant needs a tighter revocation window; it is the
  only lever that exists today;
- treat "disable the user" as "disable them within the TTL", not "cut them off now".

The fix, when sessions are revisited, is a version claim: a counter on the user row,
copied into the token and bumped by disable / demote / reset, with the guard comparing
the two. That still costs a read per request unless the counters are cached, which is
the trade-off to weigh then — not a change to slip in without deciding it.

## Endpoints

Everything is under `/api` and needs a bearer session token, except where marked. The
Kubernetes probes `GET /healthz` and `GET /readyz` sit at the root and are public;
readiness checks the database, liveness does not.

| Method | Path | Role | |
| --- | --- | --- | --- |
| POST | `/auth/login` | public | |
| POST | `/auth/redeem` | public | bootstrap or invite token → session |
| GET | `/auth/me` | any | |
| POST | `/auth/password` | any | |
| GET/PATCH | `/workspaces/current` | any / admin | |
| GET/POST | `/users` | admin | POST returns a one-time invite token |
| GET/PATCH/DELETE | `/users/:id` | admin | |
| POST | `/users/:id/invite` | admin | re-issue a token; also the password reset |
| GET | `/back-storages`, `/back-storages/:id` | any | credentials are never returned |
| POST/PATCH/DELETE | `/back-storages`, `/back-storages/:id` | admin | |
| GET/POST | `/buckets` | any | mode is fixed at creation |
| GET/DELETE | `/buckets/:id` | any | DELETE is refused while any object is locked |
| PATCH | `/buckets/:id/object-lock` | any | the default retention rule, and a *raise* of the retention ceiling |
| GET/POST | `/service-accounts` | any | POST returns the credentials, once |
| GET/PATCH/DELETE | `/service-accounts/:id` | any | |
| POST | `/service-accounts/:id/keys` | any | rotate; the old secret stops working at once |
| POST | `/service-accounts/:id/credentials` | any | mint an attested credential; the salt is untouched, so existing ones keep working |
| GET | `/service-accounts/:id/grants` | any | |
| PUT/DELETE | `/service-accounts/:id/grants/:bucketId` | any | PUT is an upsert |
| GET/PUT/DELETE | `/service-accounts/:id/policy` | any | 404 while unconfined, which is the default |
| GET | `/buckets/:id/objects?prefix=` | any | folder listing, served through the gateway |
| PUT | `/buckets/:id/objects?key=` | any | body is the object's bytes, streamed; multipart above a part |
| GET | `/buckets/:id/objects/download?key=` | any | streamed back, always as an attachment |
| POST | `/buckets/:id/objects/delete` | any | `{ keys, bypassGovernance? }`; per-key outcomes come back in the body |
| GET | `/buckets/:id/objects/lock?key=` | any | `{ lock }`, read back through the data plane; `null` when nothing holds the object |
| PUT | `/buckets/:id/objects/retention` | any | `{ key, mode?, retainUntil?, bypassGovernance? }`; neither mode nor date removes it |
| PUT | `/buckets/:id/objects/legal-hold` | any | `{ key, status }` — `ON` or `OFF` |

### Objects, and the console's own credential

The object routes exist so the console can browse a bucket **through** the S3 data plane
rather than around it: whatever the gateway does for a bucket — pass-through, re-signing
to an external backend, decryption — the browser gets for free, and this service never
grows a second, subtly different implementation of listing or reading an object.

The gateway authenticates service accounts and nothing else, so each workspace gets one
of its own, created on first use and marked `system`: hidden from `/service-accounts`,
and unreachable by id, so a user cannot rotate or delete the credential their file
browser depends on. It is granted a bucket the first time that bucket is browsed. That is
not an escalation — every member can already create a service account and grant it every
bucket — and the routes above check the session's workspace before they sign anything.

### Object Lock (ADR-002)

Three things decide where a lock operation is handled:

- **The flag and the ceiling are this service's** (ADR-002 §10, §6.1). `object_lock_enabled`
  is settable only at creation; `max_retention_days` can be raised and never lowered, which
  `PATCH :id/object-lock` enforces under a row lock rather than by comparing in memory.
- **Every retention and legal-hold *write* goes to the gateway.** `PUT ?retention` and
  `PUT ?legal-hold` are where ADR-002's rules live — the ceiling, `COMPLIANCE`
  immutability, the bypass grant — and a second writer here would be a second,
  subtly different implementation of the one thing the feature is. The routes above are
  signed S3 calls, and each one re-reads the lock afterwards so the console reports what
  the data plane holds rather than what was asked for (ADR-002 §6's "set the lock, then
  verify").
- **The file listing reads `object_retention` directly.** One query per page instead of two
  signed round trips per key, which is the difference between drawing a 500-row folder and
  not. It is read-only, and not a wider view than S3 would give the same caller: the
  console's credential holds `lock_read` on every bucket it browses.

A refusal caused by a lock is an opaque `403 AccessDenied` from the gateway, by design —
an S3 caller must not be able to use the error as a map of which objects are under
retention and until when. This service authenticates a human, so it composes the reason
from its own state instead (`object-lock.refusal.ts`): what holds the object, until when,
and whether anything can be done about it.

A governance bypass is signed with a **second** system credential, `console-bypass`, minted
the first time an admin asks for one. The browsing credential deliberately holds no
`lock_bypass`, so the key every listing, download and upload uses cannot delete an object a
retention is protecting; and the bypass grant exists only in a workspace where an override
has been asked for. It is minted before the request is signed, so the row records the ask
and not its outcome — the split is about the blast radius of the credential in constant
use, not about keeping an audit trail. The role check is in `ObjectsService`, not on the
route, so the gate travels with the capability.

`lock_bypass` is admin-only in `GrantsService` too, and that is the half that matters: a
grant carrying it is an S3 key that overrides a `GOVERNANCE` retention from any client, so
an admin-only override in the console would protect nothing if a `user` could grant itself
one. Adding the action needs the admin role; keeping one that is already on the grant does
not, because the editor sends the whole action set on every save and a rule about what the
set *contains* would make every other checkbox on that bucket unusable for a `user`.

Two secrets are shown exactly once and cannot be retrieved again, because they are not
stored: a service account's `secretKey` (only its salt is kept — ADR-001 §2) and a
one-time token (only its digest is kept). Back-storage credentials are stored, sealed,
and have no endpoint that returns them.

## Tests

```bash
pnpm --filter @confidential-s3/api test              # unit, no database needed
pnpm --filter @confidential-s3/api test:integration  # needs Postgres
```

The integration suite runs a real Nest application against a real PostgreSQL, because
most of what this service does is own a schema: the CHECK constraints, the cascades and
the three gateway views are the behaviour under test, and none of them exist in a mock.
Point `TEST_DATABASE_URL` at a throwaway database — the suite truncates between tests.

```bash
docker run -d --name cs3-pg -e POSTGRES_PASSWORD=postgres -e POSTGRES_USER=postgres \
  -e POSTGRES_DB=confidential_s3_test -p 55432:5432 postgres:17-alpine
```

is what the default `TEST_DATABASE_URL` expects.

`test/gateway-views.spec.ts` runs the gateway's own select lists against this schema. That
is not belt-and-braces: the data plane's Rust suite seeds a standalone copy of the three
views, so a column this service forgets to expose is invisible on both sides until a
deployment answers 503 — which is exactly what happened to `gateway_buckets`.
