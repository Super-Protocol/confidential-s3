# Ported modules — provenance

The gateway's authentication, policy and proxy layers are ports, not rewrites. ADR-001 §2
picks `swarm-cloud/apps/swarm-gatekeeper` as the foundation: it is the one server-side
admission proxy in the organization with a complete SigV4 verifier and the access-key
evidence envelope, and that envelope — attestation carried inside an ordinary S3
credential — is the hard part of the whole design.

Both repositories are Super-Protocol private, so the port is a straight copy with
provenance, per the ADR's open question 1.

## Source

| | |
| --- | --- |
| Repository | `Super-Protocol/swarm-cloud` (private) |
| Path | `apps/swarm-gatekeeper` |
| Commit | `259044550e80cc04dfbc50ea46290082989e4979` |
| Subject | `feat: add Azure support for Swarm test-cluster (#196)` |
| Copied | 2026-09-11 |

Every ported file repeats that SHA in its module header, next to the list of deviations,
so a file read on its own still says where it came from.

## What was taken

| This repository | Source file | Shape of the change |
| --- | --- | --- |
| `crates/gateway-core/src/error.rs` | `src/error.rs` | `GatekeeperError` → `GatewayError`; `Redis` variant replaced by a transport-agnostic `Store`; `Backend` added |
| `crates/gateway-core/src/types.rs` | `src/auth/common/types.rs` | verbatim; the control-plane records the data plane reads (`BucketMode`, `Bucket`) added alongside |
| `crates/gateway-auth/src/access_key.rs` | `src/auth/common/access_key.rs` | verbatim decoder; `encode`/`plain` added; tested against the shared vectors |
| `crates/gateway-auth/src/sigv4/parser.rs` | `src/auth/aws_sigv4/parser.rs` | percent-decoding fixed (see below); bucket/key extraction moved to `gateway-core::s3`, which also understands virtual-host addressing |
| `crates/gateway-auth/src/sigv4/signature.rs` | `src/auth/aws_sigv4/signature.rs` | constant-time signature comparison; clock-skew and presigned-expiry checks added (see below); extra headers keyed by their lowercased name; nine positional arguments grouped into `SigningParams` |
| `crates/gateway-auth/src/sigv4/mod.rs` | `src/auth/aws_sigv4/mod.rs` | Redis `IamResolver` → `ServiceAccountStore`; `AuthModule` trait dropped; stops at the identity rather than producing a normalized request |
| `crates/gateway-auth/src/evidence/client.rs` | `src/auth/evidence/client.rs` | `default_url` is optional; every URL vetted by a `SourceGuard` before it is dialled (see below) |
| `crates/gateway-auth/src/evidence/cache.rs` | `src/auth/evidence/cache.rs` | Redis L2 tier removed |
| `crates/gateway-auth/src/iam.rs` | `src/iam/` | reduced to two traits plus an in-memory implementation |
| `crates/gateway-store/` | `src/store/` (Redis) | rewritten against PostgreSQL: the same job, none of the same code |
| `crates/gateway-policy/src/engine.rs` | `src/policy/engine.rs` | rules from a `PolicyStore`; built-in model compiled in; `RwLock` → `Mutex` (evaluation needs `&mut`); an evaluation failure is a denial rather than an error (see below); advanced-mode tenant modules compiled per policy |
| `crates/gateway-policy/src/input.rs` | `src/policy/input.rs` | verbatim |
| `crates/gateway-policy/src/store.rs` | `src/store/` | reduced to a trait plus an in-memory implementation |
| `crates/gateway-proxy/src/exact_len_body.rs` | `src/proxy/exact_len_body.rs` | verbatim |
| `crates/gateway-proxy/src/forwarder.rs` | `src/proxy/forwarder.rs` | the hyper client is built once, not per request |
| `crates/gateway-proxy/src/s3_resign.rs` | `src/proxy/s3_resign.rs` | takes a resolved backend; local/external paths merged; target path constructed rather than rewritten (see below); the backend's own addressing style honoured; whole-object checksums stripped from ranged responses; `external-encrypted` refused; a signed `aws-chunked` body decoded rather than forwarded into a signature error |
| `contracts/policy/s3.rego` | `services/swarm-gatekeeper-s3/gatekeeper.yaml` (inline `policy.rego`) | reformatted and commented; the three `allow` branches share a `matches_grant` helper |

## What was deliberately left behind

- **Redis and the whole `store/` sync layer.** Confidential S3 keeps control-plane state
  in Postgres inside the confidential environment (ADR-001 §1, §5). A shared cache tier
  would put service-account salts and attestation documents outside the TEE for no gain:
  there is one gateway process per deployment.
- **`bearer_jwt` auth, the `router/` matcher tree, `passthrough` proxy, `config.rs`'s
  upstream model.** All of it exists to make one binary serve S3 *and* Docker Registry
  from a YAML file. This gateway serves S3, and its routing is bucket records in a
  database.
- **`rate_limit`, `metrics`, `audit`.** Wanted, but they are deployment concerns that
  should be designed against this product's own requirements rather than inherited.

## Bugs fixed in the port

Seven, all found by writing tests the source did not have. They are worth reporting
upstream:

1. **Percent-decoding mangled non-ASCII object keys** (`parser.rs`). The source decoded
   each `%XX` escape into a `char` via `byte as char`, so a UTF-8 multi-byte sequence
   came out as one Latin-1 character per byte. A presigned URL for an object with a
   non-ASCII name decoded to the wrong key. The port decodes into a byte buffer and
   interprets the result as UTF-8.

   The upstream decoder is character-based (`chars.by_ref().take(2)`), so it does **not**
   have the char-boundary panic that byte-index slicing would introduce. The port works on
   bytes and so does have to guard the boundary — `urldecode_preserves_multibyte_utf8`
   covers `%` followed by a multi-byte character for that reason. Only the mojibake half
   of this is a defect to report upstream.

2. **Signature comparison was not constant-time** (`signature.rs`). `expected != provided`
   on two hex strings returns as soon as the bytes differ, which leaks how many leading
   characters of a guess were right to an attacker who can time requests. Now a
   length-checked XOR fold.
3. **The bucket rewrite could rewrite the wrong thing** (`s3_resign.rs`). When the path
   did not start with the bucket name, the source fell back to
   `path.replacen(original, target, 1)` — so a request for `/other/photos/a.jpg` on a
   bucket named `photos` was forwarded as `/other/bkt-1/a.jpg`: a different object,
   silently. The port does not rewrite at all: it builds the target path from the backend
   bucket and the key, which also makes virtual-host addressing work — there the incoming
   path carries no bucket to rewrite.
4. **A header signature never expired** (`signature.rs`). The source checked no timestamp
   at all on header-authenticated requests, so one captured `Authorization` header stayed
   replayable for as long as the credential lived. Now bounded to ±15 minutes, as AWS
   does.
5. **A presigned URL with no usable `X-Amz-Expires` was eternal** (`signature.rs`). The
   source read the expiry through a chain of `if let`s and simply skipped the check when
   any of them failed to parse — so omitting the parameter, or setting it to nonsense,
   produced a URL that never expired. Missing, unparseable, zero and beyond-seven-days
   expiries are now all hard failures, and a post-dated URL is refused rather than being
   allowed to outlive the ceiling.

## Not a port: stage 4's own additions

- **Advanced-mode confinement** (`policy/engine.rs`). The source had one built-in model
  and no way for a tenant to supply their own. A module is compiled into *its own*
  Regorus engine and its `allow` is ANDed with the built-in model's, so it can narrow the
  grants and never widen them — and a module that happened to declare `package s3` cannot
  merge into the model that reads them. Compiled modules are cached by a digest of their
  source, failures included.
- **Deny on evidence-fetch failure** (`gateway/src/server.rs`, `auth/sigv4/mod.rs`). The
  source raised an unreachable evidence service as an authentication error, which took
  down unconfined accounts that carry a token but ask nothing of it. Resolution failure
  is now reported alongside the identity and refused only where ADR-001 §8 calls for it:
  when the account is confined.
- **A guard on what the evidence source may be** (`auth/evidence/guard.rs`, SUP-127).
  `evidence_source` is caller-supplied — that is ADR-001 §2's design and what lets an
  unmodified SDK carry attestation — so without a guard the client is a server-side
  request forgery primitive holding a confidential deployment's network position: cloud
  metadata at `169.254.169.254`, services on the pod's loopback, the RFC-1918 network
  around it. `SourceGuard` vets the built URL (scheme, no embedded credentials, the
  address class of a literal host) and owns the HTTP client's DNS resolver, so a *name*
  is judged on what it answers with rather than on how it reads; redirects are not
  followed, because a `Location` naming an IP literal is dialled without a resolver being
  consulted at all. A refusal travels the fetch-failure channel above, so the fail-closed
  contract is unchanged. Relaxations (`evidence.allow_http`,
  `evidence.allow_private_addresses`, `evidence.allowed_hosts`) are off by default and
  validated at startup. The response is bounded as well as the destination (SUP-134): at
  most `evidence.max_body_bytes`, measured as the body arrives and refused on a declared
  `Content-Length` over the cap before any of it is read, so a caller-named endpoint
  cannot stream at the gateway until the fetch timeout. **Both hazards are still in the
  source**, which dereferences the caller's URL unconditionally and reads whatever it
  answers with.

## Not a port: stage 3's own additions

- `crates/gateway-core/src/sealed.rs` — opening the back-storage credentials the control
  plane sealed. The source's backends came out of Redis in the clear; here they are
  ciphertext under the app master key, and this is the second implementation of a format
  the control plane also implements, pinned by shared vectors.
- **Virtual-host addressing of the backend** (`s3_resign.rs`). The source addressed every
  backend path-style. That works for Garage and MinIO but not for every S3-compatible
  service, so an external backend is addressed however its `force_path_style` says. It is
  independent of how the client addressed the gateway.
- `crates/gateway-auth/src/sigv4/chunked.rs` — `aws-chunked` framing, and the chunk chain
  that signs it (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`), verified and decoded as it
  streams. The source forwarded the client's framing verbatim after re-signing the
  headers, which cannot work: the chunk signatures chain from a seed signature that
  re-signing replaced, so the backend refused the body with its own opaque signature
  error — for a request that had already been authenticated and authorized. That is the
  default `PutObject` mode of the AWS Java SDK over plain HTTP, and terminating the
  framing at the gateway is the only place the caller's signing key exists to check it
  with. The same hazard is still in the source.

  **One decoder, both data paths.** The encrypted path has to reach the plaintext it
  seals, so it decodes the unsigned framing too — the same parser, constructed with no
  chain (`ChunkedDecoder::unsigned`). Two implementations of chunk framing would be two
  places for a divergence to become a security bug. `encrypted/aws_chunked.rs` keeps only
  that mode's policy: which framings it accepts, and where the plaintext length comes
  from. See the payload-modes table in [`README.md`](./README.md).
- `crates/gateway-proxy/src/chunked_body.rs` — the streaming body that does the decoding
  for the re-sign path, holds its last byte back until the chain has verified to its end,
  and carries a mid-stream verification failure to the handler so the caller is told
  about its signature rather than about the storage backend.

## Not a port: stage 2's own additions

- `crates/gateway-core/src/s3.rs` — operation classification and addressing. The source
  derived the policy action from the HTTP method alone, which makes `POST /bucket?delete`
  — a bulk **delete** — indistinguishable from a write, and forwards every subresource
  the gateway does not model straight to the engine.
- `crates/gateway-core/src/xml.rs` — the S3 `<Error>` and `ListAllMyBucketsResult`
  documents. The source answered failures with `text/plain`, which an AWS SDK reports as
  an unknown error and may retry.
- `crates/gateway-proxy/src/provision.rs` — creating an internal bucket in the engine on
  first use, so that "internal is always available, no registration needed" (ADR-001 §3)
  is true without a second component reaching into the engine.

## Hardened, but not a live bug

`sign_s3_request` builds its signed-header list from the caller's `extra_headers`
**lowercased**, then looked the values up out of a map keyed by the caller's *original*
casing. A caller passing `Content-Type` would have signed `content-type:` with an empty
value while forwarding the real one, and every such request would have been rejected by
the backend. Both the source and the first draft of this port only ever pass lowercase
names, so neither was broken — but nothing said so. The port lowercases at insert, and
`extra_headers_are_signed_under_their_lowercased_name` fails if that is undone. The same
latent hazard is still in the source.

6. **An unevaluable policy answered 500 instead of denying** (`policy/engine.rs`). Every
   Regorus failure was returned to the caller and rendered as `500 InternalError`. The
   reachable case is `glob.match` in regorus being backed by `wax`, which **rejects `:`
   inside a pattern**: `{"glob": "sha256:*"}` — the shape a user reaches for when
   matching a digest — cannot compile, so evaluating the rule fails. An authorization
   decision became a gateway fault, which clients retry and operators page on; and
   because one rule set is evaluated as a whole, one bad condition revoked every other
   grant the account held.

   The port cannot report a policy failure as a server error at all: `PolicyEngine::
   decide` does not return a `Result`. A rule that cannot be evaluated grants nothing,
   and the rules are re-evaluated one at a time on failure so that a broken rule denies
   only itself. Pinned by `a_condition_the_engine_cannot_evaluate_denies_instead_of_
   failing`, `an_unevaluable_rule_denies_only_itself`, the same case at the HTTP boundary
   in `gateway`'s suite, and end to end in `tests/e2e/src/confinement.e2e.ts`. **Still
   live upstream**, and the reason this list exists.

7. **An unconfined grant refused an attested caller** (`policy.rego`). The first `allow`
   branch required `input.evidence == null`, so a client that presented an evidence token
   — which a TEE-resident client does on every request — was denied by a grant that asked
   nothing of it. ADR-001 §8 says an account with no policy admits *any* client. The
   branch now checks only the grant.

## Behaviour worth knowing about

`glob.match` in regorus is backed by `wax`, which **rejects `:` inside a pattern**, so
`{"glob": "sha256:*"}` is not a usable glob. It denies rather than erroring (above), and
`contracts/policy/conditions.schema.json` refuses to save one — but use `one_of` (what
the console's simple mode generates) or `prefix` for digest-shaped values.

## Keeping the port honest

The port is a fork from here on: upstream and this copy will diverge. When a fix lands in
`swarm-gatekeeper` that matters here, port it as its own commit that says which upstream
commit it came from — not folded into unrelated work.
