# `contracts/`

The formats that more than one component has to agree on. Each lives here once; the
gateway (Rust), the control plane and the console (TypeScript) all read from this
directory rather than keeping private copies that drift.

| File | Owned format | Consumed by |
| --- | --- | --- |
| `policy/s3.rego` | The built-in admission model | Compiled into `gateway-policy` via `include_str!` |
| `policy/rule.schema.json` | One grant, as stored and as handed to the engine | Control plane validation, `src/policy.ts` types |
| `policy/conditions.schema.json` | Declarative confinement, ADR-001 §8 simple mode | Console policy editor, control plane validation |
| `fixtures/access-key-vectors.json` | Access-key envelope and secret-key vectors | Rust *and* TypeScript unit tests |
| `fixtures/sealed-value-vectors.json` | Sealed-value envelope vectors | Rust *and* TypeScript unit tests |
| `src/access-key.ts` | Envelope encode/decode, secret-key derivation | Control plane, console |
| `src/policy.ts` | Rule and condition types, object-path helper | Control plane, console |
| `src/sealed-value.ts` | At-rest envelope for back-storage credentials and bucket KEKs | Control plane; the gateway reimplements it in Rust |

## Why the vectors matter

The credential format of ADR-001 §2 is implemented twice: the gateway decodes the
envelope and re-derives the secret in Rust, the control plane mints both in TypeScript.
There is no way to make that one implementation, so instead both are tested against
`fixtures/access-key-vectors.json` — `roundTrip` / `decodeOnly` / `invalid` for the
envelope, `secretKeys` for `HMAC-SHA256(salt, access_key)`. Change the format on one side
only and the other side's test suite fails, which is the cheapest possible version of a
cross-language contract test.

The same goes for sealed values (`docs/contracts/control-plane-state.md`): the control
plane seals a back storage's credentials, the gateway opens them to reach the backend.
`fixtures/sealed-value-vectors.json` carries ciphertexts this side produced and the
gateway must decrypt, plus the malformed ones both sides must refuse. The failure this
prevents is the expensive kind — a deployment that starts cleanly and cannot read a
single external bucket.

## This package is built, not consumed as source

The control plane is a plain Node application, so it `require`s the compiled package:
`pnpm build` emits CommonJS into `dist/`, and `pnpm verify` builds before it tests. The
`types` entry still points at `src/`, so typechecking never needs a prior build.

## Known engine limitation: `glob`

`glob.match` in the gateway is regorus', backed by `wax`, and it **rejects `:` inside a
pattern**. The obvious `{"glob": "sha256:*"}` for an evidence digest is not a valid
pattern. Use `one_of` (what the console's simple mode generates) or `prefix` for
digest-shaped values; both schemas and `src/policy.ts` say so at the point of use, and
`conditions.schema.json` refuses to save one.

A pattern the engine cannot compile is a **denial**, not an error: `gateway-policy`'s
`a_condition_the_engine_cannot_evaluate_denies_instead_of_failing` pins that, and
`an_unevaluable_rule_denies_only_itself` pins that it costs the account only the rule it
is on. It used to surface as `500 InternalError` — fail-closed, but reported as a gateway
fault (fixed in SUP-123; still live upstream in `swarm-gatekeeper`).

## Where the evidence digest is read from

`evidenceDigest` is the one field the built-in model looks for in two places: the top
level of the evidence document, and `clusterSpace.evidenceDigest` — where a Super
Protocol cloud's evidence service nests it. A simple-mode policy naming a digest admits a
document carrying it in either, which is what lets a policy written in the console admit
a real confidential application (SUP-133). Nothing else is widened, and `conditions` gains
no way to address a path: [`docs/contracts/policy-input.md`](../docs/contracts/policy-input.md)
has the shapes, the exact semantics, and what would make us revisit that.

## The advanced-mode template

`advancedRegoTemplate` generates the module the console's advanced editor opens with, and
nothing on this side of the workspace can tell whether what it generates is Rego the
gateway's engine accepts — a module that does not compile denies every request, which
looks exactly like a policy that works. So its exact output is
`fixtures/advanced-policy-template.rego`: `src/policy.spec.ts` asserts the generator
against it, and `gateway-policy` compiles and evaluates it. Same arrangement as the
access-key vectors; change the template and the data plane's tests fail.

## Changing something here

Anything in this directory is a cross-component change. Update the schema, the
TypeScript types and the Rego together, run `pnpm --filter @confidential-s3/contracts test`
*and* `cargo test --manifest-path apps/gateway/Cargo.toml --workspace`, and say in the PR
which components have to be redeployed together.
