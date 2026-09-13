package sa_policy

# Confinement for one service account (ADR-001 §8).
#
# Evaluated against the documented `input`: subject, object, action, evidence.
# ANDed with the built-in model, so this narrows the bucket grants you set in the
# console and can never widen them. Anything that is not an explicit `true` denies.

import future.keywords

default allow = false

expected_digests := [
	"sha256:9f2c4e1a",
]

allow {
	input.evidence.evidenceDigest in expected_digests
}
