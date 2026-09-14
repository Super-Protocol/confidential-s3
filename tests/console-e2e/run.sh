#!/usr/bin/env bash
#
# End-to-end for the console: a real PostgreSQL, a real Garage, the real gateway, the
# real control plane and a production build of the console, driven by a real browser.
# Nothing is stubbed — if this passes, the console works against the deployment it ships
# with.
#
#   ./tests/console-e2e/run.sh                 # bring everything up, run the suite, tear it down
#   ./tests/console-e2e/run.sh objects.spec.ts # one file
#   E2E_KEEP=1 ./tests/console-e2e/run.sh      # leave the stack running afterwards
#
# Requires docker (with compose), a Rust toolchain, pnpm and Playwright's browsers
# (`pnpm exec playwright install chromium`).

set -euo pipefail

E2E_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${E2E_DIR}/../.." && pwd)"

export CONSOLE_E2E_POSTGRES_PORT="${CONSOLE_E2E_POSTGRES_PORT:-55434}"
export CONSOLE_E2E_GARAGE_PORT="${CONSOLE_E2E_GARAGE_PORT:-53910}"
export CONSOLE_E2E_GARAGE_ADMIN_PORT="${CONSOLE_E2E_GARAGE_ADMIN_PORT:-53913}"
export CONSOLE_E2E_CONSOLE_PORT="${CONSOLE_E2E_CONSOLE_PORT:-4310}"
API_PORT="${CONSOLE_E2E_API_PORT:-3010}"
# Fixed, because `gateway.console-e2e.yaml` names it too.
GATEWAY_PORT=59110

export CONSOLE_E2E_ADMIN_EMAIL="${CONSOLE_E2E_ADMIN_EMAIL:-admin@example.com}"
# What a deployment would name as its cloud's evidence service, pre-filled into the
# attested-credential form. Deliberately not the stand-in service the confinement cases
# start: those name their own source in the credential, and one case checks that this is
# what the field offers before anybody edits it.
export CONSOLE_E2E_EVIDENCE_SOURCE="${CONSOLE_E2E_EVIDENCE_SOURCE:-https://evidence.console-e2e.invalid/v1/{token}}"
export CONSOLE_E2E_BOOTSTRAP_TOKEN="${CONSOLE_E2E_BOOTSTRAP_TOKEN:-console-e2e-bootstrap-token}"
# 32 bytes. Only ever used here; a deployment generates its own as a marketplace parameter.
MASTER_KEY="Y29uc29sZS1lMmUtbWFzdGVyLWtleS0zMi1ieXRlcyE="

COMPOSE=(docker compose -f "${E2E_DIR}/docker-compose.yml")
DATABASE_URL="postgres://postgres:postgres@127.0.0.1:${CONSOLE_E2E_POSTGRES_PORT}/confidential_s3"

PIDS=()
LOG_DIR="${E2E_DIR}/logs"

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }

cleanup() {
  local status=$?
  if [[ "${E2E_KEEP:-0}" != '1' ]]; then
    for pid in "${PIDS[@]:-}"; do
      if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
        kill "${pid}" 2>/dev/null || true
        wait "${pid}" 2>/dev/null || true
      fi
    done
  fi
  if [[ ${status} -ne 0 ]]; then
    for logfile in "${LOG_DIR}"/*.log; do
      [[ -f "${logfile}" ]] || continue
      echo "--- ${logfile} ---" >&2
      tail -n 60 "${logfile}" >&2
    done
  fi
  if [[ "${E2E_KEEP:-0}" != '1' ]]; then
    "${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  else
    log "left running: console on ${CONSOLE_E2E_CONSOLE_PORT}, api on ${API_PORT}, gateway on ${GATEWAY_PORT}"
    log "stop it with: kill ${PIDS[*]:-} && docker compose -f ${E2E_DIR}/docker-compose.yml down --volumes"
  fi
  exit "${status}"
}
trap cleanup EXIT

garage_cli() { "${COMPOSE[@]}" exec -T garage /garage "$@"; }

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
  return 1
}

# A process left over from a previous run answers on the same port, and the readiness
# checks below would happily accept it — leaving the suite driving yesterday's build
# against a database that no longer exists. Refuse instead.
require_free_port() {
  local what=$1 port=$2
  if (exec 3<>"/dev/tcp/127.0.0.1/${port}") 2>/dev/null; then
    exec 3<&- 3>&-
    echo "port ${port} is already in use; something is still running there (${what})." >&2
    echo "stop it, or set the matching CONSOLE_E2E_* variable to a free port." >&2
    exit 1
  fi
}

require_free_port 'the console' "${CONSOLE_E2E_CONSOLE_PORT}"
require_free_port 'the control plane' "${API_PORT}"
require_free_port 'the gateway' "${GATEWAY_PORT}"

mkdir -p "${LOG_DIR}"
rm -f "${LOG_DIR}"/*.log

log 'starting postgres and garage'
"${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
"${COMPOSE[@]}" up -d

wait_for 'postgres' 60 "${COMPOSE[@]}" exec -T postgres pg_isready -U postgres -d confidential_s3
wait_for 'garage' 60 garage_cli status

# A fresh Garage accepts no writes until a storage layout is applied.
log 'assigning the garage layout'
NODE_ID="$(garage_cli status | awk '/NO ROLE ASSIGNED|^[0-9a-f]{16}/ {print $1; exit}')"
if [[ -z "${NODE_ID}" ]]; then
  echo 'could not read the garage node id' >&2
  garage_cli status >&2
  exit 1
fi
garage_cli layout assign -z e2e -c 1G "${NODE_ID}"
garage_cli layout apply --version 1
wait_for 'garage layout' 30 garage_cli bucket list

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

log 'building the stack'
pnpm --dir "${REPO_ROOT}" --filter @confidential-s3/contracts build
pnpm --dir "${REPO_ROOT}" --filter @confidential-s3/api build
pnpm --dir "${REPO_ROOT}" --filter @confidential-s3/console build
cargo build --manifest-path "${REPO_ROOT}/apps/gateway/Cargo.toml" -p gateway

# The control plane owns the schema and runs its migrations on boot, so it goes first:
# the gateway's three views do not exist until it has.
log "starting the control plane on ${API_PORT}"
PORT="${API_PORT}" \
DATABASE_URL="${DATABASE_URL}" \
MASTER_KEY="${MASTER_KEY}" \
BOOTSTRAP_ADMIN_EMAIL="${CONSOLE_E2E_ADMIN_EMAIL}" \
BOOTSTRAP_TOKEN="${CONSOLE_E2E_BOOTSTRAP_TOKEN}" \
BOOTSTRAP_WORKSPACE_NAME="Console E2E" \
GATEWAY_S3_ENDPOINT="http://127.0.0.1:${GATEWAY_PORT}" \
  node "${REPO_ROOT}/apps/api/dist/main.js" >"${LOG_DIR}/api.log" 2>&1 &
PIDS+=($!)
wait_for 'the control plane' 90 curl -fsS "http://127.0.0.1:${API_PORT}/readyz"

# The same master key the control plane got: it seals a registered back storage's
# credentials on one side and opens them on the other, so a run where the two differ has
# a gateway that cannot read anything external. The gateway has required it since the
# encrypted mode landed, and this suite went red the day it did.
log "starting the gateway on ${GATEWAY_PORT}"
DATABASE_URL="${DATABASE_URL}" \
INTERNAL_ENGINE_ENDPOINT="http://127.0.0.1:${CONSOLE_E2E_GARAGE_PORT}" \
INTERNAL_ENGINE_ACCESS_KEY="${ENGINE_ACCESS_KEY}" \
INTERNAL_ENGINE_SECRET_KEY="${ENGINE_SECRET_KEY}" \
MASTER_KEY="${MASTER_KEY}" \
GATEWAY_CONFIG="${E2E_DIR}/gateway.console-e2e.yaml" \
RUST_LOG="${RUST_LOG:-info}" \
  "${REPO_ROOT}/apps/gateway/target/debug/gateway" >"${LOG_DIR}/gateway.log" 2>&1 &
PIDS+=($!)
wait_for 'the gateway' 60 curl -fsS "http://127.0.0.1:${GATEWAY_PORT}/readyz"

# The standalone server, not `next start`: it is what the container image runs, and it
# is the only form `output: 'standalone'` actually supports. Next traces the server's
# dependencies but copies neither the static assets nor the public files.
log "starting the console on ${CONSOLE_E2E_CONSOLE_PORT}"
STANDALONE="${REPO_ROOT}/apps/console/.next/standalone/apps/console"
rm -rf "${STANDALONE}/.next/static"
cp -r "${REPO_ROOT}/apps/console/.next/static" "${STANDALONE}/.next/static"

PORT="${CONSOLE_E2E_CONSOLE_PORT}" \
HOSTNAME=127.0.0.1 \
API_BASE_URL="http://127.0.0.1:${API_PORT}/api" \
S3_PUBLIC_ENDPOINT="http://127.0.0.1:${GATEWAY_PORT}" \
EVIDENCE_SOURCE_URL="${CONSOLE_E2E_EVIDENCE_SOURCE}" \
  node "${STANDALONE}/server.js" >"${LOG_DIR}/console.log" 2>&1 &
PIDS+=($!)
wait_for 'the console' 90 curl -fsS "http://127.0.0.1:${CONSOLE_E2E_CONSOLE_PORT}/login"

log 'running the suite'
cd "${E2E_DIR}"
# The confinement cases drive the gateway directly with the credential the console just
# issued: a policy the UI writes is only proven by the data plane enforcing it.
export CONSOLE_E2E_S3_ENDPOINT="http://127.0.0.1:${GATEWAY_PORT}"
pnpm exec playwright test "$@"
