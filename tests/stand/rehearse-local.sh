#!/usr/bin/env bash
#
# The local dress rehearsal for `object-lock.sh`: bring the three published images up as a
# stack, create a lock-enabled bucket in **each of the three modes** and the two
# credentials the acceptance run needs, then run it once per mode.
#
#   ./tests/stand/rehearse-local.sh                      # the images CI last published
#   IMAGE_TAG=develop-8c0c4b6 ./tests/stand/rehearse-local.sh
#   KEEP=1 ./tests/stand/rehearse-local.sh               # leave the stack up
#
# This is not a substitute for the stand run — there is no ingress, no TLS and no
# attestation in the path here. What it is for is the other direction: it proves the
# acceptance script itself is correct and that the *published images* enforce what they
# are supposed to, before anyone spends a stand deployment finding out. Everything the
# console would do by hand on the stand is done here against the control plane directly,
# which is why it only works where that port is reachable.
#
# Requires docker with compose, `aws` and `mc` on PATH, and network access to ghcr.io.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WT="${WT:-$(cd "${HERE}/../.." && pwd)}"
TAG="${IMAGE_TAG:-develop}"

export GATEWAY_IMAGE="ghcr.io/super-protocol/confidential-s3/gateway:${TAG}"
export API_IMAGE="ghcr.io/super-protocol/confidential-s3/api:${TAG}"
export CONSOLE_IMAGE="ghcr.io/super-protocol/confidential-s3/console:${TAG}"
export SMOKE_API_PORT="${SMOKE_API_PORT:-3121}"
export SMOKE_GATEWAY_PORT="${SMOKE_GATEWAY_PORT:-9121}"
export SMOKE_CONSOLE_PORT="${SMOKE_CONSOLE_PORT:-4321}"

hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c "1-$1"; }
ENGINE_ACCESS_KEY="GK$(hex 24)"
ENGINE_SECRET_KEY="$(hex 64)"
MASTER_KEY="$(hex 64)"
BOOTSTRAP_TOKEN="rehearsal-$(hex 32)"
export ENGINE_ACCESS_KEY ENGINE_SECRET_KEY MASTER_KEY BOOTSTRAP_TOKEN
ADMIN_EMAIL='admin@example.com'
ADMIN_PASSWORD="rehearsal-$(hex 8)"

COMPOSE=(docker compose -f "${WT}/tests/images/docker-compose.yml" -p sup996)
API="http://127.0.0.1:${SMOKE_API_PORT}"
GATEWAY="http://127.0.0.1:${SMOKE_GATEWAY_PORT}"

cleanup() {
  local st=$?
  if [[ ${st} -ne 0 ]]; then "${COMPOSE[@]}" logs --no-color --tail 60 gateway api >&2 || true; fi
  if [[ "${KEEP:-0}" != '1' ]]; then
    "${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  fi
  exit "${st}"
}
trap cleanup EXIT

echo "==> bringing up ${TAG}"
"${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
"${COMPOSE[@]}" up -d --wait --wait-timeout 420 >/dev/null

TOKEN=''
api() {
  local method=$1 path=$2 body=${3:-}
  curl -fsS -X "$method" "${API}/api${path}" \
    ${TOKEN:+-H "authorization: Bearer ${TOKEN}"} \
    ${body:+-H 'content-type: application/json' -d "$body"}
}
field() { node -e 'let b="";process.stdin.on("data",c=>b+=c).on("end",()=>{const v=process.argv[1].split(".").reduce((o,k)=>o?.[k],JSON.parse(b));process.stdout.write(v==null?"":String(v))})' "$1"; }

curl -fsS "${API}/readyz" >/dev/null
curl -fsS "${GATEWAY}/readyz" >/dev/null
echo "==> control plane and gateway ready"

TOKEN=$(api POST /auth/redeem \
  "{\"email\":\"${ADMIN_EMAIL}\",\"token\":\"${BOOTSTRAP_TOKEN}\",\"password\":\"${ADMIN_PASSWORD}\"}" \
  | field accessToken)
[[ -n "${TOKEN}" ]] || { echo 'no session'; exit 1; }

# ---------------------------------------------------------------------------
# A backend, for the two external modes. The same Garage, reached by the
# gateway on the compose network — an `external` bucket's backend bucket has to
# exist already, because the gateway does not provision one.
# ---------------------------------------------------------------------------
NETWORK="$("${COMPOSE[@]}" ps --format json gateway | sed -n 's/.*"Networks":"\([^"]*\)".*/\1/p' | head -1)"
[[ -n "${NETWORK}" ]] || { echo 'could not resolve the compose network'; exit 1; }
echo "==> creating the backend buckets on ${NETWORK}"
docker run --rm --network "${NETWORK}" \
  -e AWS_ACCESS_KEY_ID="${ENGINE_ACCESS_KEY}" \
  -e AWS_SECRET_ACCESS_KEY="${ENGINE_SECRET_KEY}" \
  -e AWS_DEFAULT_REGION=garage \
  -e AWS_EC2_METADATA_DISABLED=true \
  --entrypoint /bin/sh amazon/aws-cli:2.22.0 -c '
    for b in ext-backend enc-backend; do
      aws --endpoint-url http://garage:3900 s3api create-bucket --bucket "$b" >/dev/null
    done
    aws --endpoint-url http://garage:3900 s3api list-buckets --query "Buckets[].Name" --output text'

STORAGE_ID=$(api POST /back-storages \
  "{\"name\":\"rehearsal\",\"endpoint\":\"http://garage:3900\",\"region\":\"garage\",\"forcePathStyle\":true,\"accessKeyId\":\"${ENGINE_ACCESS_KEY}\",\"secretAccessKey\":\"${ENGINE_SECRET_KEY}\"}" \
  | field id)
[[ -n "${STORAGE_ID}" ]] || { echo 'back storage not registered'; exit 1; }
echo "==> back storage ${STORAGE_ID}"

# ---------------------------------------------------------------------------
# One lock-enabled bucket per mode.
# ---------------------------------------------------------------------------
declare -A BUCKET_IDS
make_bucket() { # make_bucket <name> <mode> [backend-bucket]
  local body
  if [[ -n "${3:-}" ]]; then
    body="{\"name\":\"$1\",\"mode\":\"$2\",\"backStorageId\":\"${STORAGE_ID}\",\"backendBucket\":\"$3\",\"objectLockEnabled\":true,\"maxRetentionDays\":3650}"
  else
    body="{\"name\":\"$1\",\"mode\":\"$2\",\"objectLockEnabled\":true,\"maxRetentionDays\":3650}"
  fi
  local out id
  out=$(api POST /buckets "${body}")
  id=$(printf '%s' "${out}" | field id)
  [[ -n "${id}" ]] || { echo "bucket $1 not created: ${out}"; exit 1; }
  BUCKET_IDS["$1"]="${id}"
  printf '    %s (%s) %s\n' "$1" "$2" "${id}"
}

echo '==> creating one lock-enabled bucket per mode'
make_bucket vault internal
make_bucket extvault external ext-backend
make_bucket encvault external_encrypted enc-backend

# ---------------------------------------------------------------------------
# The two credentials: one without `lock_bypass`, one with it.
# ---------------------------------------------------------------------------
mint() { # mint <name> <actions-json>
  local creds account
  creds=$(api POST /service-accounts "{\"name\":\"$1\"}")
  account=$(printf '%s' "${creds}" | field serviceAccount.id)
  for bucket in vault extvault encvault; do
    api PUT "/service-accounts/${account}/grants/${BUCKET_IDS[$bucket]}" "{\"actions\":$2}" >/dev/null
  done
  printf '%s %s\n' "$(printf '%s' "${creds}" | field accessKey)" "$(printf '%s' "${creds}" | field secretKey)"
}

read -r PLAIN_KEY PLAIN_SECRET < <(mint stand '["read","write","list","delete","lock_read","lock_write"]')
read -r BYPASS_KEY BYPASS_SECRET < <(mint stand-bypass '["read","write","list","delete","lock_read","lock_write","lock_bypass"]')
echo '==> minted a key without lock_bypass and a key with it, granted on all three buckets'

# ---------------------------------------------------------------------------
# The acceptance run, once per mode.
# ---------------------------------------------------------------------------
FAILURES=0
for bucket in vault extvault encvault; do
  printf '\n######## %s ########\n' "${bucket}"
  set +e
  env -u AWS_REQUEST_CHECKSUM_CALCULATION -u AWS_RESPONSE_CHECKSUM_VALIDATION \
    S3_ENDPOINT="${GATEWAY}" \
    BUCKET="${bucket}" \
    AWS_ACCESS_KEY_ID="${PLAIN_KEY}" AWS_SECRET_ACCESS_KEY="${PLAIN_SECRET}" \
    BYPASS_ACCESS_KEY_ID="${BYPASS_KEY}" BYPASS_SECRET_ACCESS_KEY="${BYPASS_SECRET}" \
    "${WT}/tests/stand/object-lock.sh"
  st=$?
  set -e
  printf '######## %s: exit %d ########\n' "${bucket}" "${st}"
  [[ ${st} -eq 0 ]] || FAILURES=$((FAILURES + 1))
done

printf '\n==> %d of 3 modes failed\n' "${FAILURES}"
exit "${FAILURES}"
