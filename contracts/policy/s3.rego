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
#     "action": "read|write|delete|list|lock_read|lock_write|lock_bypass",
#     "evidence": null | { ... } }
#
# The three lock actions are ADR-002 §8. The model treats them exactly as the other four —
# `matches_grant` compares `policy.action == input.action` and nothing in this file
# enumerates the action set — so they are independent of `read`/`write` in both directions
# by construction rather than by a rule that could be got wrong. A bucket with no lock
# configuration therefore behaves exactly as it did before they existed: the gateway never
# normalizes a request into one of them.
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

# The values a condition on `field` is checked against — usually the one the document
# carries at its top level, and for `evidenceDigest` also the one a Swarm cloud nests.
#
# A Super Protocol cloud's evidence service answers
# `{ "namespace": {…}, "clusterSpace": { "evidenceDigest": … } }`, while the shape
# docs/contracts/policy-input.md describes — and the one simple mode was written against
# — carries `evidenceDigest` at the top level. Both are real documents from real
# deployments, so a simple-mode policy naming a digest matches either.
#
# Deliberately this one field and these two locations rather than a general
# path-addressed condition: `conditions` is public schema surface we would then support
# forever, and two known shapes do not pay for it. A third real shape is the trigger to
# revisit — docs/contracts/policy-input.md says so where a policy author will read it.
field_values(field, evidence) = values {
	direct := {value | value := evidence[field]}

	# `clusterSpace.evidenceDigest` is nullable: a cluster space with no digest yet
	# answers `null`, which is the document saying it carries no digest rather than a
	# value to match against.
	nested := {value |
		field == "evidenceDigest"
		value := evidence.clusterSpace.evidenceDigest
		value != null
	}

	values := direct | nested
}

# Scalar: exact match.
check_field(field, expected, evidence) {
	not is_object(expected)
	expected in field_values(field, evidence)
}

# Operators. Each is one clause, so an unknown operator matches nothing and the
# rule is simply not satisfied.
check_field(field, expected, evidence) {
	is_object(expected)
	expected.gte
	expected.lte
	some value in field_values(field, evidence)
	value >= expected.gte
	value <= expected.lte
}

check_field(field, expected, evidence) {
	is_object(expected)
	expected.gte
	not expected.lte
	some value in field_values(field, evidence)
	value >= expected.gte
}

check_field(field, expected, evidence) {
	is_object(expected)
	expected.lte
	not expected.gte
	some value in field_values(field, evidence)
	value <= expected.lte
}

check_field(field, expected, evidence) {
	is_object(expected)
	expected.one_of
	some value in field_values(field, evidence)
	value == expected.one_of[_]
}

# The one negative operator, so the only one that reads every value rather than
# looking for a satisfying one: a document must not carry the excluded value in *any*
# of the locations the field is read from. `count` keeps a field the document does not
# carry at all a denial, as it was before there was more than one place to look.
check_field(field, expected, evidence) {
	is_object(expected)
	expected.not_eq
	values := field_values(field, evidence)
	count(values) > 0
	every value in values {
		value != expected.not_eq
	}
}

check_field(field, expected, evidence) {
	is_object(expected)
	expected.prefix
	some value in field_values(field, evidence)
	startswith(value, expected.prefix)
}

check_field(field, expected, evidence) {
	is_object(expected)
	expected.glob
	some value in field_values(field, evidence)
	glob.match(expected.glob, [], value)
}

# Recursive subset match over a nested object — registered by the gateway as a
# custom built-in, see gateway-policy::engine.
check_field(field, expected, evidence) {
	is_object(expected)
	expected.tree_match
	some value in field_values(field, evidence)
	is_object(value)
	custom.tree_match(expected.tree_match, value)
}
