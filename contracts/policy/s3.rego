# Built-in S3 admission model for the Confidential S3 gateway.
#
# Ported from the inline `policy.rego` block of
# `swarm-cloud/services/swarm-gatekeeper-s3/gatekeeper.yaml`
# at commit 259044550e80cc04dfbc50ea46290082989e4979, reformatted and commented.
#
# This file is the single source of truth for the model: the gateway compiles it in
# (`apps/gateway/crates/gateway-policy`), the control plane validates `conditions`
# against `contracts/policy/conditions.schema.json`, and the console's "simple mode"
# generates conditions that this model interprets. Editing it changes every one of them —
# keep `conditions.schema.json` in step.
#
# input:
#   { "subject": "<sa id>", "object": "/s3/<bucket id>/<key>",
#     "action": "read|write|delete|list", "evidence": null | { ... } }
# data.s3.policies: the rules that apply to input.subject, shape per contracts/policy/rule.schema.json
#
# Default deny. Three ways a request is admitted, mirroring ADR-001 §8:
#   1. an unconfined rule                           — ordinary S3, the default;
#   2. `conditions.evidence == "exists"`            — any attested caller;
#   3. field conditions                             — an attested caller whose evidence matches.
# A rule with conditions never admits a caller that brought no evidence.
#
# An unconfined rule admits whoever holds the credential, attested or not: ADR-001 §8 says
# a service account with no policy "admits any client", and a caller does not become less
# welcome by carrying evidence nobody asked for. Making branch 1 require `evidence == null`
# would lock a TEE-resident client — which always presents its token — out of every
# unconfined bucket it was granted.
#
# Evidence the gateway could not dereference arrives here as `null`, so a confined rule
# denies it (ADR-001 §8: "deny on fetch failure whenever a confinement policy is set").

package s3

import future.keywords

default allow = false

# 1. Unconfined rule: nothing is asked of the caller.
allow {
	some policy in data.s3.policies
	not policy.conditions
	matches_grant(policy)
}

# 2. Any attested caller.
allow {
	some policy in data.s3.policies
	policy.conditions.evidence == "exists"
	input.evidence != null
	matches_grant(policy)
}

# 3. Attested caller whose evidence satisfies every declared field condition.
allow {
	some policy in data.s3.policies
	policy.conditions
	not policy.conditions.evidence
	input.evidence != null
	match_evidence_fields(policy.conditions, input.evidence)
	matches_grant(policy)
}

# Subject, object and action parts of a rule, shared by all three branches.
matches_grant(policy) {
	policy.subject == input.subject
	glob.match(policy.object, ["/"], input.object)
	policy.action == input.action
	policy.effect == "allow"
}

match_evidence_fields(conditions, evidence) {
	every field, expected in conditions {
		check_field(field, expected, evidence)
	}
}

# Scalar: exact match.
check_field(field, expected, evidence) {
	not is_object(expected)
	evidence[field] == expected
}

# Operators. Each is one clause, so an unknown operator matches nothing and the
# rule is simply not satisfied.
check_field(field, expected, evidence) {
	is_object(expected)
	expected.gte
	expected.lte
	evidence[field] >= expected.gte
	evidence[field] <= expected.lte
}

check_field(field, expected, evidence) {
	is_object(expected)
	expected.gte
	not expected.lte
	evidence[field] >= expected.gte
}

check_field(field, expected, evidence) {
	is_object(expected)
	expected.lte
	not expected.gte
	evidence[field] <= expected.lte
}

check_field(field, expected, evidence) {
	is_object(expected)
	expected.one_of
	evidence[field] == expected.one_of[_]
}

check_field(field, expected, evidence) {
	is_object(expected)
	expected.not_eq
	evidence[field] != expected.not_eq
}

check_field(field, expected, evidence) {
	is_object(expected)
	expected.prefix
	startswith(evidence[field], expected.prefix)
}

check_field(field, expected, evidence) {
	is_object(expected)
	expected.glob
	glob.match(expected.glob, [], evidence[field])
}

# Recursive subset match over a nested object — registered by the gateway as a
# custom built-in, see gateway-policy::engine.
check_field(field, expected, evidence) {
	is_object(expected)
	expected.tree_match
	is_object(evidence[field])
	custom.tree_match(expected.tree_match, evidence[field])
}
