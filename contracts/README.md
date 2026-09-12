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
pattern, and a pattern the engine cannot compile makes the whole evaluation fail —
fail-closed, but as a 500 rather than a clean denial. Use `one_of` (what the console's
simple mode generates) or `prefix` for digest-shaped values. Both schemas and
`src/policy.ts` say so at the point of use, and
`gateway-policy`'s `a_glob_pattern_regorus_cannot_compile_fails_closed` pins the
behaviour.

## Changing something here

Anything in this directory is a cross-component change. Update the schema, the
TypeScript types and the Rego together, run `pnpm --filter @confidential-s3/contracts test`
*and* `cargo test --manifest-path apps/gateway/Cargo.toml --workspace`, and say in the PR
which components have to be redeployed together.
