#!/usr/bin/env bash
#
# The Object Lock acceptance run, against a deployment that is already up — a marketplace
# deployment on its published S3 hostname included.
#
# `tests/e2e` drives the same verbs against a gateway this repository built. This script
# exists for the claim that suite cannot make: that the *published images*, behind the
# *published hostname*, with TLS and an ingress in the path, refuse what they are supposed
# to refuse. It is what the stand verification of a release runs, and what a QA hand-off
# attaches the transcript of.
#
#   S3_ENDPOINT=https://s3.example.conf-apps.superprotocol.dev \
#   BUCKET=vault \
#   AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... \
#   BYPASS_ACCESS_KEY_ID=... BYPASS_SECRET_ACCESS_KEY=... \
#     ./tests/stand/object-lock.sh
#
# What has to exist first, from the console (bucket lifecycle is the control plane's, so
# none of it is reachable over S3):
#
#   1. A bucket created **with Object Lock enabled** — the flag is creation-time only.
#      Its mode does not matter; run the script once per mode to cover all three.
#   2. A service account with `read`, `write`, `list`, `delete`, `lock_read` and
#      `lock_write` on it — and deliberately **not** `lock_bypass`. That is the ordinary
#      key, in `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`.
#   3. A second service account with the same grants **plus** `lock_bypass`, in
#      `BYPASS_ACCESS_KEY_ID` / `BYPASS_SECRET_ACCESS_KEY`. Optional: without it the two
#      bypass checks are skipped and the script says so, loudly, rather than passing
#      quietly on nine checks out of eleven.
#
# Requires `aws` and `mc` on PATH (or `AWS_CLI` / `MC` pointing at them). Nothing else.
# It writes only under the prefix in `PREFIX` and removes what it wrote.
set -uo pipefail

AWS_CLI="${AWS_CLI:-$(command -v aws || true)}"
MC="${MC:-$(command -v mc || true)}"
PREFIX="${PREFIX:-stand-object-lock/$(date -u +%Y%m%dT%H%M%SZ)}"
REGION="${AWS_DEFAULT_REGION:-us-east-1}"

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
pass() { printf '  \033[0;32mok\033[0m    %s\n' "$*"; PASSED=$((PASSED + 1)); }
fail() { printf '  \033[0;31mFAIL\033[0m  %s\n' "$*" >&2; FAILED=$((FAILED + 1)); }
skip() { printf '  \033[0;33mskip\033[0m  %s\n' "$*"; SKIPPED=$((SKIPPED + 1)); }
die()  { printf '\033[0;31m%s\033[0m\n' "$*" >&2; exit 2; }

PASSED=0
FAILED=0
SKIPPED=0

[[ -n "${S3_ENDPOINT:-}" ]] || die 'S3_ENDPOINT is required (the published https:// hostname)'
[[ -n "${BUCKET:-}" ]]      || die 'BUCKET is required (a bucket created with Object Lock enabled)'
[[ -n "${AWS_ACCESS_KEY_ID:-}" && -n "${AWS_SECRET_ACCESS_KEY:-}" ]] \
  || die 'AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are required'
[[ -n "${AWS_CLI}" ]] || die 'no aws CLI found: install it or set AWS_CLI'
[[ -n "${MC}" ]]      || die 'no mc found: install it or set MC'

# SUP-999. The AWS CLI's default `request_checksum_calculation = when_supported` frames an
# upload body as `aws-chunked` and announces `STREAMING-UNSIGNED-PAYLOAD-TRAILER`; the
# gateway used to forward both and Garage refused the literal, so `aws s3 cp` needed an
# environment variable a customer has no reason to know about. The whole point of this run
# is that it works with nothing exported, so an override here would invalidate it.
if [[ -n "${AWS_REQUEST_CHECKSUM_CALCULATION:-}" || -n "${AWS_RESPONSE_CHECKSUM_VALIDATION:-}" ]]; then
  die 'AWS_REQUEST_CHECKSUM_CALCULATION / AWS_RESPONSE_CHECKSUM_VALIDATION are set.
This run has to use the CLI exactly as a customer does (SUP-999). Unset them and run again.'
fi

WORK="$(mktemp -d)"
MC_CONFIG="${WORK}/mc"
trap 'rm -rf "${WORK}"' EXIT

RETAIN_UNTIL="$(date -u -d '+2 days' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null \
  || date -u -v+2d +%Y-%m-%dT%H:%M:%SZ)"
[[ -n "${RETAIN_UNTIL}" ]] || die 'could not compute a retain-until date'

LOCKED_KEY="${PREFIX}/locked.txt"
FREE_KEY="${PREFIX}/unlocked.txt"
HOLD_KEY="${PREFIX}/legal-hold.txt"

printf 'confidential-s3 stand run\n'       > "${WORK}/payload.txt"
printf 'confidential-s3 stand run, again\n' > "${WORK}/replacement.txt"

# ---------------------------------------------------------------------------
# The two credentials, as both clients take them. Path style: virtual-host
# addressing needs a wildcard record the marketplace does not write.
# ---------------------------------------------------------------------------
base_env=(
  "AWS_DEFAULT_REGION=${REGION}"
  'AWS_S3_ADDRESSING_STYLE=path'
  'AWS_EC2_METADATA_DISABLED=true'
  'AWS_PAGER='
)

aws_as() { # aws_as <plain|bypass> <args...>
  local who=$1; shift
  local key secret
  if [[ "${who}" == 'bypass' ]]; then
    key="${BYPASS_ACCESS_KEY_ID}"; secret="${BYPASS_SECRET_ACCESS_KEY}"
  else
    key="${AWS_ACCESS_KEY_ID}"; secret="${AWS_SECRET_ACCESS_KEY}"
  fi
  env -u AWS_REQUEST_CHECKSUM_CALCULATION -u AWS_RESPONSE_CHECKSUM_VALIDATION \
    "${base_env[@]}" "AWS_ACCESS_KEY_ID=${key}" "AWS_SECRET_ACCESS_KEY=${secret}" \
    "${AWS_CLI}" --endpoint-url "${S3_ENDPOINT}" "$@" 2>&1
}

aws_plain()  { aws_as plain  "$@"; }
aws_bypass() { aws_as bypass "$@"; }

# Every check below wants both the output and the exit status of one command, and a
# refusal is the expected result half the time — so `set -e` is off and this is the one
# place that reads `$?`.
out=''
status=0
capture() { out="$("$@")"; status=$?; return 0; }

mc_cmd() { "${MC}" --config-dir "${MC_CONFIG}" "$@" 2>&1; }

HAS_BYPASS=0
if [[ -n "${BYPASS_ACCESS_KEY_ID:-}" && -n "${BYPASS_SECRET_ACCESS_KEY:-}" ]]; then
  HAS_BYPASS=1
fi

log "endpoint ${S3_ENDPOINT}, bucket ${BUCKET}, prefix ${PREFIX}"

# ---------------------------------------------------------------------------
# 1. The bucket reports what it is.
# ---------------------------------------------------------------------------
log 'the bucket says it is locked, and says it is versioned'

versioning="$(aws_plain s3api get-bucket-versioning --bucket "${BUCKET}")"
if grep -q '"Status": *"Enabled"' <<<"${versioning}"; then
  pass 'get-bucket-versioning says Enabled'
else
  fail "get-bucket-versioning did not say Enabled: ${versioning}"
fi

lock_config="$(aws_plain s3api get-object-lock-configuration --bucket "${BUCKET}")"
if grep -q '"ObjectLockEnabled": *"Enabled"' <<<"${lock_config}"; then
  pass 'get-object-lock-configuration says Enabled'
else
  fail "get-object-lock-configuration did not say Enabled: ${lock_config}"
fi

# ---------------------------------------------------------------------------
# 2. Upload with the CLI exactly as it ships (SUP-999), and read it back.
# ---------------------------------------------------------------------------
log 'aws s3 cp, with no checksum override'

for key in "${LOCKED_KEY}" "${FREE_KEY}" "${HOLD_KEY}"; do
  capture aws_plain s3 cp "${WORK}/payload.txt" "s3://${BUCKET}/${key}"
  if ((status != 0)); then
    fail "aws s3 cp of ${key} failed: ${out}"
  fi
done
roundtrip="$(aws_plain s3 cp "s3://${BUCKET}/${LOCKED_KEY}" "${WORK}/read-back.txt")"
if [[ -f "${WORK}/read-back.txt" ]] && cmp -s "${WORK}/payload.txt" "${WORK}/read-back.txt"; then
  pass 'three objects uploaded and one read back byte-for-byte'
else
  fail "the object did not come back unchanged: ${roundtrip}"
fi

# ---------------------------------------------------------------------------
# 3. A retention, set and reported — through both clients.
# ---------------------------------------------------------------------------
log 'a retention, set and reported'

capture aws_plain s3api put-object-retention --bucket "${BUCKET}" --key "${LOCKED_KEY}" \
  --retention "{\"Mode\":\"GOVERNANCE\",\"RetainUntilDate\":\"${RETAIN_UNTIL}\"}"
if ((status == 0)); then
  pass 'put-object-retention accepted (Content-MD5 and checksum headers and all)'
else
  fail "put-object-retention failed: ${out}"
fi

retention="$(aws_plain s3api get-object-retention --bucket "${BUCKET}" --key "${LOCKED_KEY}")"
if grep -q '"Mode": *"GOVERNANCE"' <<<"${retention}"; then
  pass 'get-object-retention reports the lock'
else
  fail "get-object-retention did not report the lock: ${retention}"
fi

mc_cmd alias set stand "${S3_ENDPOINT}" "${AWS_ACCESS_KEY_ID}" "${AWS_SECRET_ACCESS_KEY}" \
  --api S3v4 >/dev/null
mc_info="$(mc_cmd retention info "stand/${BUCKET}/${LOCKED_KEY}")"
if grep -qi 'GOVERNANCE' <<<"${mc_info}"; then
  pass 'mc retention info reports the lock — mc reads GetBucketVersioning first'
else
  fail "mc retention info did not report the lock: ${mc_info}"
fi

mc_versions="$(mc_cmd ls --versions "stand/${BUCKET}/${LOCKED_KEY}")"
if grep -q "$(basename "${LOCKED_KEY}")" <<<"${mc_versions}"; then
  pass 'mc ls --versions lists the object — ListObjectVersions answers'
else
  fail "mc ls --versions listed nothing: ${mc_versions}"
fi

# ---------------------------------------------------------------------------
# 4 and 5. The refusals: delete and overwrite.
# ---------------------------------------------------------------------------
log 'the refusals'

capture aws_plain s3api delete-object --bucket "${BUCKET}" --key "${LOCKED_KEY}"
if ((status != 0)) && grep -qi 'AccessDenied\|Access Denied' <<<"${out}"; then
  pass 'delete of a locked object is refused with AccessDenied'
else
  fail "delete of a locked object was not refused with AccessDenied: ${out}"
fi

capture aws_plain s3 cp "${WORK}/replacement.txt" "s3://${BUCKET}/${LOCKED_KEY}"
if ((status != 0)) && grep -qi 'AccessDenied\|Access Denied' <<<"${out}"; then
  pass 'overwrite of a locked object is refused with AccessDenied'
else
  fail "overwrite of a locked object was not refused: ${out}"
fi

# And the bytes are still the original ones, which is the claim that matters.
rm -f "${WORK}/after-refusal.txt"
aws_plain s3 cp "s3://${BUCKET}/${LOCKED_KEY}" "${WORK}/after-refusal.txt" >/dev/null
if cmp -s "${WORK}/payload.txt" "${WORK}/after-refusal.txt"; then
  pass 'the locked object still holds the original bytes'
else
  fail 'the locked object changed despite the refusal'
fi

# ---------------------------------------------------------------------------
# 6. `rm --recursive` — the unlocked keys go, the locked ones stay, and the
#    batch is not refused wholesale. A `501` here is a release blocker: it would
#    mean DeleteObjects read the body as `aws-chunked` framing.
# ---------------------------------------------------------------------------
log 'aws s3 rm --recursive over a prefix holding both'

capture aws_plain s3 rm --recursive "s3://${BUCKET}/${PREFIX}/"
if grep -qi 'NotImplemented\|501' <<<"${out}"; then
  fail "rm --recursive answered NotImplemented — DeleteObjects rejected the body: ${out}"
else
  listing="$(aws_plain s3api list-objects-v2 --bucket "${BUCKET}" --prefix "${PREFIX}/")"
  if grep -q "${FREE_KEY}" <<<"${listing}"; then
    fail "rm --recursive left the unlocked key behind: ${listing}"
  elif ! grep -q "${LOCKED_KEY}" <<<"${listing}"; then
    fail "rm --recursive deleted the locked key: ${listing}"
  else
    pass 'rm --recursive removed the unlocked key and left the locked one'
  fi
fi

# ---------------------------------------------------------------------------
# 7. A legal hold, set and cleared. `HOLD_KEY` survived the recursive delete
#    only if it is still there; it had no retention, so it is gone — put it back
#    and lock it with a hold instead of a date.
# ---------------------------------------------------------------------------
log 'a legal hold, set and cleared'

aws_plain s3 cp "${WORK}/payload.txt" "s3://${BUCKET}/${HOLD_KEY}" >/dev/null
capture aws_plain s3api put-object-legal-hold --bucket "${BUCKET}" --key "${HOLD_KEY}" \
  --legal-hold 'Status=ON'
if ((status == 0)); then
  pass 'put-object-legal-hold ON accepted'
else
  fail "put-object-legal-hold ON failed: ${out}"
fi

hold="$(aws_plain s3api get-object-legal-hold --bucket "${BUCKET}" --key "${HOLD_KEY}")"
if grep -q '"Status": *"ON"' <<<"${hold}"; then
  pass 'get-object-legal-hold reports ON'
else
  fail "get-object-legal-hold did not report ON: ${hold}"
fi

capture aws_plain s3api delete-object --bucket "${BUCKET}" --key "${HOLD_KEY}"
if ((status != 0)) && grep -qi 'AccessDenied\|Access Denied' <<<"${out}"; then
  pass 'a legal hold alone refuses the delete — no retention date involved'
else
  fail "a legal hold did not refuse the delete: ${out}"
fi

capture aws_plain s3api put-object-legal-hold --bucket "${BUCKET}" --key "${HOLD_KEY}" \
  --legal-hold 'Status=OFF'
if ((status == 0)); then
  pass 'the legal hold is cleared by lock_write — no bypass needed'
else
  fail "clearing the legal hold failed: ${out}"
fi

capture aws_plain s3api delete-object --bucket "${BUCKET}" --key "${HOLD_KEY}"
if ((status == 0)); then
  pass 'with the hold cleared, the object deletes'
else
  fail "the object did not delete after the hold was cleared: ${out}"
fi

# ---------------------------------------------------------------------------
# 8. The governance bypass — with the grant and without it.
# ---------------------------------------------------------------------------
log 'the governance bypass'

capture aws_plain s3api delete-object --bucket "${BUCKET}" --key "${LOCKED_KEY}" \
  --bypass-governance-retention
if ((status != 0)) && grep -qi 'AccessDenied\|Access Denied' <<<"${out}"; then
  pass 'the bypass header alone does nothing without the lock_bypass grant'
else
  fail "a key without lock_bypass bypassed the retention: ${out}"
fi

if [[ "${HAS_BYPASS}" == '1' ]]; then
  capture aws_bypass s3api delete-object --bucket "${BUCKET}" --key "${LOCKED_KEY}" \
    --bypass-governance-retention
  if ((status == 0)); then
    pass 'with the grant, the bypass deletes the object under GOVERNANCE'
  else
    fail "the bypass failed for a key holding lock_bypass: ${out}"
  fi
else
  skip 'the bypass-with-the-grant check: BYPASS_ACCESS_KEY_ID is not set'
  skip "cleanup of ${LOCKED_KEY}: it stays under GOVERNANCE until ${RETAIN_UNTIL}"
fi

# ---------------------------------------------------------------------------
# What is left behind.
# ---------------------------------------------------------------------------
log 'cleanup'
remaining="$(aws_plain s3api list-objects-v2 --bucket "${BUCKET}" --prefix "${PREFIX}/" \
  --query 'Contents[].Key' --output text)"
if [[ -z "${remaining}" || "${remaining}" == 'None' ]]; then
  pass "nothing left under ${PREFIX}/"
else
  printf '  %s\n' "still under ${PREFIX}/: ${remaining}"
fi

printf '\n%d passed, %d failed, %d skipped\n' "${PASSED}" "${FAILED}" "${SKIPPED}"
[[ "${FAILED}" -eq 0 ]] || exit 1
[[ "${SKIPPED}" -eq 0 ]] || exit 3
