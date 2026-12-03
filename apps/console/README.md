# `@confidential-s3/console`

The MinIO-like console: buckets and their objects, access keys and their grants, back
storages, members. Built on `@confidential-router/ui` (Tailwind 4, shadcn/Radix, dark by
default), vendored into `libs/ui` — see that package's README for how it is kept in step
with its upstream.

```bash
pnpm --filter @confidential-s3/console dev     # needs API_BASE_URL pointing at a control plane
pnpm --filter @confidential-s3/console test    # vitest: the pure helpers and the design vocabulary
./tests/console-e2e/run.sh                     # Playwright against the whole stack
```

## Shape

Server-rendered, with no data-fetching client. Pages are server components that read the
control plane; mutations are server actions; the only client components are the ones that
need a dialog, a file picker or a progress bar.

That is a consequence of one decision: **the session token never reaches the browser.**
The control plane authenticates with a bearer token good for the whole workspace, and
putting that in `localStorage` — or in any JavaScript-readable cookie — would put it
inside reach of any script on the page. Instead it lives in an httpOnly cookie, is read
only in `lib/session.ts`, and every call to the API goes through `lib/api.ts` on the
server. The browser gets HTML.

| Concern | Where |
| --- | --- |
| Session cookie, claims | `src/lib/session.ts` (`server-only`) |
| API client, error mapping, 401 handling | `src/lib/api.ts` (`server-only`) |
| Server-action result shape | `src/lib/form.ts` |
| Folder arithmetic for the browser | `src/lib/object-paths.ts` |
| Shell, navigation, role gating | `src/components/{app-shell,sidebar-nav,navigation}.tsx` |
| One screen per feature | `src/components/<feature>/`, routed from `src/app/(console)/` |

## Objects

The file browser goes **through** the S3 data plane, not around it: listing, upload,
download and delete are ordinary S3 calls the control plane signs to the gateway with the
workspace's console credential (`apps/api/src/objects/`). Routing, re-signing to an
external backend and — once it lands — decryption are the gateway's, so the browser works
the same on all three bucket modes without knowing which one it is looking at.

Bytes do not pass through a server action: `src/app/bff/buckets/[bucketId]/objects/`
holds two route handlers that stream a body in either direction, and upload uses
`XMLHttpRequest` because it is still the only browser API that reports progress.

## Object Lock

ADR-002, and the console is the half of it a human sees. Three things shape the screens:

- **The flag is creation-time only**, so the create form says so rather than letting
  someone look for it on a bucket that can never have it. The form also collects the
  retention ceiling, and starts it at a finite value — a `COMPLIANCE` retention is the one
  thing here no credential can undo, so "unlimited" is the wrong default (ADR-002 §6.1).
- **A refusal has to be readable.** The data plane answers a locked delete with an opaque
  `403 AccessDenied` on purpose; the console says what holds the object and until when, and
  whether the reader can do anything about it. Both halves exist: the browser pre-empts the
  delete it has just rendered as refused, and the control plane turns the authoritative
  refusal into the same sentence for the case where the page was stale.
- **The product's claims are strings, not JSX.** Every sentence the console makes about
  what a mode guarantees lives in `src/components/objects/object-lock.ts` and is unit
  tested, because two of them are bounded by ADR-002 §11: a `COMPLIANCE` retention cannot
  be shortened through any API *this deployment exposes* — not "not even the account root"
  — and an `external` bucket's protection ends where the gateway's monopoly on its backend
  ends.

A governance bypass is offered to an `admin` alone, as a disclosure that has to be opened
rather than a checkbox beside Delete, and never for a `COMPLIANCE` retention or a legal
hold — neither yields to it. The matching `lock_bypass` checkbox in the service-account
editor is admin-only for the same reason, and refused by the control plane whatever this
console renders: an admin-only override here would protect nothing if a `user` could grant
itself a key that overrides a retention from any S3 client. Everything else about a lock is
open to both roles, because the control plane's bucket and object routes are.

## Configuration

| Variable | Meaning |
| --- | --- |
| `API_BASE_URL` | The control plane, as the console reaches it. Defaults to `http://localhost:3000/api`. Server-side only. |
| `S3_PUBLIC_ENDPOINT` | The S3 endpoint shown to users on the overview, so they can point a client at it. Optional. |
| `EVIDENCE_SOURCE_URL` | This cloud's evidence service, pre-filled into the attested-credential form. Optional, and editable there — a caller may attest somewhere else. |

None of these is `NEXT_PUBLIC_`: that would bake them into the client bundle at build time and
make one image unusable across two deployments.

## Deployment

`output: 'standalone'`, so the image runs `.next/standalone/apps/console/server.js` with
`.next/static` copied in beside it — `next start` is not supported with this output and
the end-to-end suite launches the same server the chart will.

The console is the only public surface it needs: the browser talks to it and to nothing
else, so a deployment may keep the control plane entirely inside the cluster. Publishing
the API as well is fine — nothing here depends on the browser being able to reach it.

## Extension points

- **Attested credentials** (ADR-001 §2, SUP-126). `components/service-accounts/attested-credential-card.tsx`
  mints a credential whose access-key envelope carries a caller's evidence token. It sits
  beside the policy editor because the two are halves of one decision: a confined key
  with no attested credential admits nobody.
- **Confinement policy editor** (ADR-001 §8, SUP-123). `components/service-accounts/confinement-card.tsx`
  reads the policy the API already serves and states what it means; the simple-mode digest
  form and the Rego editor land in that card.
