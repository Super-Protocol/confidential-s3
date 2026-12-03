#!/usr/bin/env bash
#
# End-to-end: a real PostgreSQL, a real Garage as the internal engine, a second real
# Garage standing in for somebody else's S3, the real gateway binary, and the AWS SDK as
# the client. Nothing here is stubbed — if this passes, an `aws s3` command works, against
# an internal bucket and against a registered external one alike.
#
#   ./tests/e2e/run.sh                 # bring everything up, run the suite, tear it down
#   E2E_KEEP=1 ./tests/e2e/run.sh      # leave it running afterwards for poking at
#   E2E_SKIP_CLI=1 ./tests/e2e/run.sh  # skip the `aws` / `mc` specs (offline)
#
# Requires docker (with compose), a Rust toolchain and pnpm.
#
# It also drives the **real** `aws` and `mc` clients (ADR-002: the versioning surface
# exists so that other people's tools work, and only their tools can witness that). Both
# are fetched into `tests/e2e/.bin` and cached between runs; set `E2E_SKIP_CLI=1` to run
# without them, which is loud on purpose — a quiet skip is how an acceptance criterion
# stops being true without anyone noticing.

set -euo pipefail

E2E_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${E2E_DIR}/../.." && pwd)"

export E2E_POSTGRES_PORT="${E2E_POSTGRES_PORT:-55433}"
export E2E_GARAGE_PORT="${E2E_GARAGE_PORT:-53900}"
export E2E_GARAGE_ADMIN_PORT="${E2E_GARAGE_ADMIN_PORT:-53903}"
export E2E_EXTERNAL_PORT="${E2E_EXTERNAL_PORT:-59000}"
# The tenant's own credential on their own S3, fixed so that a kept-running stand can be
# poked at by hand. Garage decides what a credential looks like — `GK` and 24 hex digits
# for the id, 64 for the secret — so these are shaped like that rather than readable.
export E2E_EXTERNAL_ACCESS_KEY="${E2E_EXTERNAL_ACCESS_KEY:-GK099c82e4f1ebb20c9f2652e4}"
export E2E_EXTERNAL_SECRET_KEY="${E2E_EXTERNAL_SECRET_KEY:-7fc29c7aa2409d9c4f361b6c1aa9aba660a1d93b82419601da391582ac703a07}"
export E2E_EXTERNAL_ENDPOINT="http://127.0.0.1:${E2E_EXTERNAL_PORT}"
# Fixed, because `gateway.e2e.yaml` names it too.
E2E_GATEWAY_PORT=59100
# The app master key, as the chart's `generated` parameter would supply it. It seals the
# back-storage credentials in the control plane and opens them in the gateway, so both
# sides of this run take it from here — a suite that generated one per component would
# pass with two implementations that never agreed.
export E2E_MASTER_KEY="${E2E_MASTER_KEY:-$(node -e 'process.stdout.write(require("node:crypto").randomBytes(32).toString("hex"))')}"

COMPOSE=(docker compose -f "${E2E_DIR}/docker-compose.yml")
GATEWAY_PID=""
GATEWAY_LOG="${E2E_DIR}/gateway.log"

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }

cleanup() {
  local status=$?
  if [[ -n "${GATEWAY_PID}" ]] && kill -0 "${GATEWAY_PID}" 2>/dev/null; then
    kill "${GATEWAY_PID}" 2>/dev/null || true
    wait "${GATEWAY_PID}" 2>/dev/null || true
  fi
  if [[ ${status} -ne 0 && -f "${GATEWAY_LOG}" ]]; then
    echo '--- gateway log ---' >&2
    tail -n 100 "${GATEWAY_LOG}" >&2
  fi
  if [[ "${E2E_KEEP:-0}" != '1' ]]; then
    "${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  else
    log "left running: postgres on ${E2E_POSTGRES_PORT}, garage on ${E2E_GARAGE_PORT}, external s3 on ${E2E_EXTERNAL_PORT}"
  fi
  exit "${status}"
}
trap cleanup EXIT

# `garage` reads its own config, so every CLI call goes through the container.
garage_cli() { "${COMPOSE[@]}" exec -T garage /garage "$@"; }
external_cli() { "${COMPOSE[@]}" exec -T external-s3 /garage "$@"; }
psql_cli() {
  "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U postgres -d confidential_s3 "$@"
}

wait_for() {
  local what=$1 attempts=$2
  shift 2
  for _ in $(seq "${attempts}"); do
    if "$@" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "timed out waiting for ${what}" >&2
  "$@" >&2 || true
  return 1
}

# A gateway left over from another run — this repository has more than one worktree, and
# the port below is fixed because the config file names it — answers here and passes the
# readiness check, leaving the suite driving someone else's engine credential. Refuse
# instead of failing later with an unrecognizable error.
if (exec 3<>"/dev/tcp/127.0.0.1/${E2E_GATEWAY_PORT}") 2>/dev/null; then
  exec 3<&- 3>&-
  echo "port ${E2E_GATEWAY_PORT} is already in use; another gateway is running there." >&2
  echo "stop it before running this suite." >&2
  exit 1
fi

log 'starting postgres and both garages'
"${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
"${COMPOSE[@]}" up -d

wait_for 'postgres' 60 "${COMPOSE[@]}" exec -T postgres pg_isready -U postgres -d confidential_s3
wait_for 'garage' 60 garage_cli status
wait_for 'the external s3' 60 external_cli status

# A fresh Garage has no storage layout, so it accepts no writes until one is applied.
# Both of them need one, and each is its own single-node cluster.
assign_layout() {
  local what=$1
  shift
  local node_id
  node_id="$("$@" status | awk '/NO ROLE ASSIGNED|^[0-9a-f]{16}/ {print $1; exit}')"
  if [[ -z "${node_id}" ]]; then
    echo "could not read the ${what} node id" >&2
    "$@" status >&2
    return 1
  fi
  "$@" layout assign -z e2e -c 1G "${node_id}"
  "$@" layout apply --version 1
  wait_for "the ${what} layout" 30 "$@" bucket list
}

log 'assigning the garage layouts'
assign_layout 'garage' garage_cli
assign_layout 'external s3' external_cli

# One credential for the whole engine: tenant isolation is the gateway's job, and the
# engine is never reachable from outside (ADR-001 §4). `--create-bucket` is what lets the
# gateway provision an internal bucket the first time a request touches it.
log 'creating the engine credential'
KEY_INFO="$(garage_cli key create gateway)"
ENGINE_ACCESS_KEY="$(echo "${KEY_INFO}" | awk '/Key ID:/ {print $3}')"
ENGINE_SECRET_KEY="$(echo "${KEY_INFO}" | awk '/Secret key:/ {print $3}')"
if [[ -z "${ENGINE_ACCESS_KEY}" || -z "${ENGINE_SECRET_KEY}" ]]; then
  echo 'could not read the garage key' >&2
  echo "${KEY_INFO}" >&2
  exit 1
fi
garage_cli key allow --create-bucket "${ENGINE_ACCESS_KEY}"

# The tenant's credential on their own S3, imported rather than generated so it is the
# fixed value the bootstrap and the specs already hold. `--create-bucket` is for
# `bootstrap-external.mjs`, which creates the backend buckets as their owner would — the
# gateway itself never creates a bucket on a registered backend (ADR-001 §3).
log 'importing the external backend credential'
external_cli key import --yes -n tenant "${E2E_EXTERNAL_ACCESS_KEY}" "${E2E_EXTERNAL_SECRET_KEY}" >/dev/null
external_cli key allow --create-bucket "${E2E_EXTERNAL_ACCESS_KEY}" >/dev/null

log 'applying the control-plane contract and seed'
psql_cli < "${REPO_ROOT}/apps/gateway/tests/fixtures/control-plane-contract.sql"
psql_cli < "${E2E_DIR}/seed.sql"

# The suite imports `@confidential-s3/contracts`, which resolves to its compiled `dist`.
# A fresh clone — and every CI run of this job — has none, so building it is part of the
# bring-up rather than something the caller is expected to have remembered.
log 'building the contracts package'
pnpm --dir "${REPO_ROOT}" --filter @confidential-s3/contracts build

# The external buckets are seeded from a script rather than from SQL: their rows carry
# the backend's credentials sealed under this run's master key, and the sealing has to be
# done by the control plane's own implementation.
log 'creating the external buckets on the external s3 and seeding their routing'
(cd "${E2E_DIR}" && node bootstrap-external.mjs) | psql_cli

# The real clients the CLI spec drives. Cached, because the AWS CLI is an 80 MB download
# and nothing about it changes between runs.
E2E_BIN="${E2E_DIR}/.bin"
MC_RELEASE='RELEASE.2025-08-13T08-35-41Z'

# An `aws` or `mc` already on PATH is used as it is — the GitHub runners ship the AWS CLI,
# and a developer who has either installed does not need a second copy.
resolve_aws_cli() {
  if command -v aws >/dev/null 2>&1; then
    command -v aws
    return
  fi
  if [[ ! -x "${E2E_BIN}/aws" ]]; then
    log 'fetching the AWS CLI' >&2
    local work
    work="$(mktemp -d)"
    curl -fsSL -o "${work}/awscli.zip" 'https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip'
    unzip -q "${work}/awscli.zip" -d "${work}"
    "${work}/aws/install" -i "${E2E_BIN}/aws-cli" -b "${E2E_BIN}" --update >&2
    rm -rf "${work}"
  fi
  echo "${E2E_BIN}/aws"
}

resolve_mc() {
  if command -v mc >/dev/null 2>&1; then
    command -v mc
    return
  fi
  if [[ ! -x "${E2E_BIN}/mc" ]]; then
    log 'fetching the MinIO client' >&2
    curl -fsSL -o "${E2E_BIN}/mc" \
      "https://github.com/minio/mc/releases/download/${MC_RELEASE}/mc.linux-amd64.${MC_RELEASE}"
    chmod +x "${E2E_BIN}/mc"
  fi
  echo "${E2E_BIN}/mc"
}

if [[ "${E2E_SKIP_CLI:-0}" == '1' ]]; then
  log 'E2E_SKIP_CLI=1 — the aws and mc specs will be skipped'
else
  mkdir -p "${E2E_BIN}"
  E2E_AWS_CLI="$(resolve_aws_cli)"
  E2E_MC="$(resolve_mc)"
  export E2E_AWS_CLI E2E_MC
  "${E2E_AWS_CLI}" --version
  "${E2E_MC}" --version | head -1
fi

log 'building the gateway'
cargo build --manifest-path "${REPO_ROOT}/apps/gateway/Cargo.toml" -p gateway

log "starting the gateway on ${E2E_GATEWAY_PORT}"
DATABASE_URL="postgres://postgres:postgres@127.0.0.1:${E2E_POSTGRES_PORT}/confidential_s3" \
INTERNAL_ENGINE_ENDPOINT="http://127.0.0.1:${E2E_GARAGE_PORT}" \
INTERNAL_ENGINE_ACCESS_KEY="${ENGINE_ACCESS_KEY}" \
INTERNAL_ENGINE_SECRET_KEY="${ENGINE_SECRET_KEY}" \
MASTER_KEY="${E2E_MASTER_KEY}" \
GATEWAY_CONFIG="${E2E_DIR}/gateway.e2e.yaml" \
RUST_LOG="${RUST_LOG:-info}" \
  "${REPO_ROOT}/apps/gateway/target/debug/gateway" >"${GATEWAY_LOG}" 2>&1 &
GATEWAY_PID=$!

wait_for 'the gateway' 60 curl -fsS "http://127.0.0.1:${E2E_GATEWAY_PORT}/readyz"

log 'running the suite'
cd "${E2E_DIR}"
E2E_ENDPOINT="http://127.0.0.1:${E2E_GATEWAY_PORT}" \
E2E_GARAGE_ENDPOINT="http://127.0.0.1:${E2E_GARAGE_PORT}" \
E2E_ENGINE_ACCESS_KEY="${ENGINE_ACCESS_KEY}" \
E2E_ENGINE_SECRET_KEY="${ENGINE_SECRET_KEY}" \
E2E_GATEWAY_LOG="${GATEWAY_LOG}" \
E2E_MC_CONFIG_DIR="${E2E_DIR}/.bin/mc-config" \
  pnpm exec vitest run "$@"
