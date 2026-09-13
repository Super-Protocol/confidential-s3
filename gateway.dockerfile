# syntax=docker/dockerfile:1
#
# gateway — the S3 data plane: SigV4 verification, bucket routing, the internal
# Garage engine, external re-signing, envelope encryption and the embedded
# gatekeeper.
#
# Build from the repository root; the whole workspace is the build context.
#
#   docker build -f gateway.dockerfile -t confidential-s3-gateway .
#   docker run --rm -p 9100:9100 \
#     -e DATABASE_URL=... -e MASTER_KEY=... \
#     -e INTERNAL_ENGINE_ENDPOINT=... -e INTERNAL_ENGINE_ACCESS_KEY=... \
#     -e INTERNAL_ENGINE_SECRET_KEY=... confidential-s3-gateway
#
# Two stages: a Rust toolchain that produces one binary, and a Debian slim
# runtime that holds the binary and a certificate store — no compiler, no cargo
# registry, no sources.

ARG RUST_IMAGE=rust:1.98.1-bookworm
ARG RUNTIME_IMAGE=debian:bookworm-slim

# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------
FROM ${RUST_IMAGE} AS builder
WORKDIR /src

# `apps/gateway/rust-toolchain.toml` asks rustup for `stable`, which would make
# the compiler whatever was released the morning of the build rather than what
# this base image pins. A published digest is meant to be a property of the
# source, so the base image wins: this is the one place the two may disagree.
ENV RUSTUP_TOOLCHAIN=1.98.1 \
    CARGO_TERM_COLOR=always \
    CARGO_INCREMENTAL=0

# The workspace layout, not just the crates: the policy engine and the signature
# verifier compile `contracts/` in with `include_str!`, by a path relative to the
# repository root. A build that flattened `apps/gateway/` into the context root
# would fail on the first of them.
COPY contracts ./contracts
COPY apps/gateway/Cargo.toml apps/gateway/Cargo.lock ./apps/gateway/
WORKDIR /src/apps/gateway

# The manifests with empty crate roots, so the dependency build is a layer of
# its own: editing a source file then rebuilds this workspace's seven crates
# rather than the several hundred they pull in. Nothing of this stub survives —
# the real crates are copied over it below.
COPY apps/gateway/crates ./crates
RUN for crate in crates/*/; do \
      rm -rf "$crate/src" "$crate/tests"; \
      mkdir -p "$crate/src"; \
      : > "$crate/src/lib.rs"; \
      printf 'fn main() {}\n' > "$crate/src/main.rs"; \
    done \
 && cargo build --release --locked -p gateway \
 && rm -rf crates

# The real sources.
COPY apps/gateway/crates ./crates
# `touch`, because the stub roots above may carry a newer mtime than the files
# that replaced them, and cargo decides what to rebuild by mtime.
RUN find crates -name '*.rs' -exec touch {} + \
 && cargo build --release --locked -p gateway \
 && strip target/release/gateway

# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------
FROM ${RUNTIME_IMAGE} AS runner

# Outbound TLS — an external S3 backend, an evidence service — goes through
# rustls with roots compiled in, but a deployment terminating on a private CA
# mounts one into the system store, which has to exist for that to be possible.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 1001 gateway \
 && useradd --system --uid 1001 --gid gateway --no-create-home gateway

COPY --from=builder /src/apps/gateway/target/release/gateway /usr/local/bin/gateway

USER gateway
EXPOSE 9100

ENV RUST_LOG=info

# No HEALTHCHECK: the image carries no HTTP client to run one with, and the two
# things that deploy it — the chart and the end-to-end compose files — both probe
# `/healthz` and `/readyz` themselves. A healthcheck that shelled out to the
# binary would report the process, which is the half that never fails.
#
# The first argument is the configuration file; without one the gateway takes
# every value from its defaults and the environment, which is how the chart
# supplies them.
ENTRYPOINT ["/usr/local/bin/gateway"]
