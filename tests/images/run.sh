#!/usr/bin/env bash
#
# Smoke test for the three published images. Not a substitute for tests/e2e — it
# does not try to cover behaviour. What it covers is the half that suite cannot:
# that the *images* are a stack. A build that compiles and an image that serves
# are different claims, and only one of them is what a marketplace deploys.
#
#   ./tests/images/run.sh                      # against locally built images
#   IMAGE_TAG=build42 ./tests/images/run.sh     # against what CI just published
#   SMOKE_KEEP=1 ./tests/images/run.sh          # leave the stack running
#
# Requires docker with compose. Everything else comes out of the images.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

REGISTRY="${REGISTRY:-ghcr.io}"
REPOSITORY="${GITHUB_REPOSITORY:-super-protocol/confidential-s3}"
REPOSITORY="${REPOSITORY,,}"

# With no tag, the locally built images; with one, what CI published under it.
if [[ -n "${IMAGE_TAG:-}" ]]; then
  export GATEWAY_IMAGE="${REGISTRY}/${REPOSITORY}/gateway:${IMAGE_TAG}"
  export API_IMAGE="${REGISTRY}/${REPOSITORY}/api:${IMAGE_TAG}"
  export CONSOLE_IMAGE="${REGISTRY}/${REPOSITORY}/console:${IMAGE_TAG}"
else
  export GATEWAY_IMAGE="${GATEWAY_IMAGE:-confidential-s3-gateway:local}"
  export API_IMAGE="${API_IMAGE:-confidential-s3-api:local}"
  export CONSOLE_IMAGE="${CONSOLE_IMAGE:-confidential-s3-console:local}"
fi

export SMOKE_API_PORT="${SMOKE_API_PORT:-3020}"
export SMOKE_GATEWAY_PORT="${SMOKE_GATEWAY_PORT:-9120}"
export SMOKE_CONSOLE_PORT="${SMOKE_CONSOLE_PORT:-4320}"

# Garage will not import a credential in any other shape: `GK` and 24 hex
# characters, then 64 hex characters. The chart derives exactly this from one
# generated marketplace parameter; here it is random per run.
hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c "1-$1"; }
export ENGINE_ACCESS_KEY="GK$(hex 24)"
export ENGINE_SECRET_KEY="$(hex 64)"
export MASTER_KEY="$(hex 64)"
export BOOTSTRAP_TOKEN="smoke-$(hex 32)"
ADMIN_EMAIL='admin@example.com'
ADMIN_PASSWORD="smoke-password-$(hex 8)"

COMPOSE=(docker compose -f "${HERE}/docker-compose.yml")
API="http://127.0.0.1:${SMOKE_API_PORT}"
GATEWAY="http://127.0.0.1:${SMOKE_GATEWAY_PORT}"
CONSOLE="http://127.0.0.1:${SMOKE_CONSOLE_PORT}"

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
pass() { printf '  \033[0;32mok\033[0m    %s\n' "$*"; }
die()  { printf '  \033[0;31mFAIL\033[0m  %s\n' "$*" >&2; exit 1; }

cleanup() {
  local status=$?
  if [[ ${status} -ne 0 ]]; then
    "${COMPOSE[@]}" logs --no-color --tail 80 >&2 || true
  fi
  if [[ "${SMOKE_KEEP:-0}" != '1' ]]; then
    "${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  fi
  exit "${status}"
}
trap cleanup EXIT

log "bringing up ${GATEWAY_IMAGE}, ${API_IMAGE}, ${CONSOLE_IMAGE}"
"${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
"${COMPOSE[@]}" up -d --wait --wait-timeout 300

# ---------------------------------------------------------------------------
# The three services answer.
# ---------------------------------------------------------------------------
log 'readiness'
curl -fsS "${API}/readyz"        >/dev/null || die 'the control plane is not ready'
pass 'control plane /readyz'
curl -fsS "${GATEWAY}/readyz"    >/dev/null || die 'the gateway is not ready'
pass 'gateway /readyz'
curl -fsS "${CONSOLE}/login" | grep -qi '<html' || die 'the console did not serve a sign-in page'
pass 'console /login'

# ---------------------------------------------------------------------------
# The control plane seeded an administrator from its bootstrap parameters, and
# the token it was given redeems once.
# ---------------------------------------------------------------------------
log 'first sign-in'
api() {
  local method=$1 path=$2 body=${3:-}
  curl -fsS -X "$method" "${API}/api${path}" \
    ${TOKEN:+-H "authorization: Bearer ${TOKEN}"} \
    ${body:+-H 'content-type: application/json' -d "$body"}
}

# `sed` on a JSON body reads whichever key happens to come last, which is how a
# green check turns into a wrong one. Every field below is read as JSON.
field() { node -e 'let b="";process.stdin.on("data",c=>b+=c).on("end",()=>{const v=process.argv[1].split(".").reduce((o,k)=>o?.[k],JSON.parse(b));process.stdout.write(v==null?"":String(v))})' "$1"; }

TOKEN=''
TOKEN=$(api POST /auth/redeem \
  "{\"email\":\"${ADMIN_EMAIL}\",\"token\":\"${BOOTSTRAP_TOKEN}\",\"password\":\"${ADMIN_PASSWORD}\"}" \
  | field accessToken)
[[ -n "${TOKEN}" ]] || die 'redeeming the bootstrap token returned no session'
pass 'the bootstrap token was redeemed'

api GET /auth/me | grep -q '"role":"admin"' || die 'the seeded account is not an administrator'
pass 'the seeded account is an administrator'

# ---------------------------------------------------------------------------
# A bucket, a service account and a grant — the three rows the data plane reads
# its views from.
# ---------------------------------------------------------------------------
log 'control plane round trip'
BUCKET_ID=$(api POST /buckets '{"name":"smoke","mode":"internal"}' | field id)
[[ -n "${BUCKET_ID}" ]] || die 'creating an internal bucket returned no id'
pass "internal bucket smoke (${BUCKET_ID})"

CREDENTIALS=$(api POST /service-accounts '{"name":"smoke"}')
ACCOUNT_ID=$(printf '%s' "${CREDENTIALS}" | field serviceAccount.id)
SMOKE_ACCESS_KEY=$(printf '%s' "${CREDENTIALS}" | field accessKey)
SMOKE_SECRET_KEY=$(printf '%s' "${CREDENTIALS}" | field secretKey)
[[ -n "${ACCOUNT_ID}" && -n "${SMOKE_ACCESS_KEY}" && -n "${SMOKE_SECRET_KEY}" ]] \
  || die 'creating a service account returned no credential'
pass "service account smoke (${SMOKE_ACCESS_KEY})"

api PUT "/service-accounts/${ACCOUNT_ID}/grants/${BUCKET_ID}" \
  '{"actions":["read","write","list","delete"]}' >/dev/null
pass 'granted read, write, list and delete on the bucket'

# ---------------------------------------------------------------------------
# The part no unit test reaches: a signed request, through the gateway, into the
# engine the Job bootstrapped, and back out with the same bytes.
# ---------------------------------------------------------------------------
log 'an object, signed, through the gateway'
NETWORK="$("${COMPOSE[@]}" ps --format json gateway | sed -n 's/.*"Networks":"\([^"]*\)".*/\1/p' | head -1)"
[[ -n "${NETWORK}" ]] || die 'could not resolve the compose network'

aws_cli() {
  docker run --rm --network "${NETWORK}" \
    -e AWS_ACCESS_KEY_ID="${SMOKE_ACCESS_KEY}" \
    -e AWS_SECRET_ACCESS_KEY="${SMOKE_SECRET_KEY}" \
    -e AWS_DEFAULT_REGION=us-east-1 \
    -e AWS_EC2_METADATA_DISABLED=true \
    --entrypoint /bin/sh amazon/aws-cli:2.22.0 -c "$1"
}

ROUND_TRIP=$(aws_cli '
  set -e
  printf "confidential-s3 smoke\n" > /tmp/object.txt
  aws --endpoint-url http://gateway:9100 s3api put-object \
    --bucket smoke --key smoke/object.txt --body /tmp/object.txt > /dev/null
  aws --endpoint-url http://gateway:9100 s3api get-object \
    --bucket smoke --key smoke/object.txt /tmp/read-back.txt > /dev/null
  cat /tmp/read-back.txt
')
[[ "${ROUND_TRIP}" == 'confidential-s3 smoke' ]] \
  || die "the object did not come back unchanged: [${ROUND_TRIP}]"
pass 'put, get, byte-for-byte'

# An unsigned request has to be refused, or none of the above means anything.
UNSIGNED=$(curl -s -o /dev/null -w '%{http_code}' "${GATEWAY}/smoke/smoke/object.txt")
[[ "${UNSIGNED}" == '403' ]] || die "an unsigned GET answered ${UNSIGNED}, not 403"
pass 'an unsigned request is refused'

log 'everything passed'
