package lab.gate

import rego.v1

default allow := false

allow if count(deny) == 0

ev(kind) := [e |
	some e in input.evidence
	e.kind == kind
	e.verified == true
]

# build-identity: must exist
deny contains "no verified build-identity evidence" if {
	count(ev("build-identity")) == 0
}

# build-identity: commit must be signed
deny contains "build-identity: signature not verified" if {
	some e in ev("build-identity")
	e.predicate.signatureVerified != true
}

# build-identity: must match the expected content tree
deny contains "build-identity belongs to different content" if {
	some e in ev("build-identity")
	e.predicate.tree != input.expected_tree
}

# unit-test: must exist
deny contains "no verified unit-test evidence" if {
	count(ev("unit-test")) == 0
}

# unit-test: no failures allowed
deny contains "unit-test: failed tests > 0" if {
	some e in ev("unit-test")
	e.predicate.failed > 0
}

# security-scan: required for STAGING (and above)
deny contains "no verified security-scan evidence" if {
	input.stage == "STAGING"
	count(ev("security-scan")) == 0
}

# security-scan: no critical findings
deny contains "security-scan: critical findings > 0" if {
	input.stage == "STAGING"
	some e in ev("security-scan")
	e.predicate.critical > 0
}

# PROD: release-approval must exist with the required role
required_role := "Release Manager"

deny contains "no verified release-approval evidence" if {
	input.stage == "PROD"
	count(ev("release-approval")) == 0
}

deny contains msg if {
	input.stage == "PROD"
	count(ev("release-approval")) > 0
	count([a | some a in ev("release-approval"); a.predicate.role == required_role]) == 0
	msg := sprintf("no release-approval by a Release Manager (found roles: %v)", [[a.predicate.role | some a in ev("release-approval")]])
}
