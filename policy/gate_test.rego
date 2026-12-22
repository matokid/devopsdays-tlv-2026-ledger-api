package lab.gate

import rego.v1

# --- helpers ---

good_build_id := {
	"kind": "build-identity",
	"verified": true,
	"signer": "test",
	"predicate": {"signatureVerified": true, "tree": "abc123"},
}

good_unit_test := {
	"kind": "unit-test",
	"verified": true,
	"signer": "test",
	"predicate": {"failed": 0, "passed": 10},
}

good_scan := {
	"kind": "security-scan",
	"verified": true,
	"signer": "test",
	"predicate": {"critical": 0, "high": 2},
}

base_dev := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [good_build_id, good_unit_test],
}

base_staging := {
	"stage": "STAGING",
	"expected_tree": "abc123",
	"evidence": [good_build_id, good_unit_test, good_scan],
}

# --- allow cases ---

test_allow_dev if {
	allow with input as base_dev
}

test_allow_staging if {
	allow with input as base_staging
}

# --- deny: no build-identity ---

test_deny_no_build_identity if {
	deny["no verified build-identity evidence"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_unit_test],
	}
}

# --- deny: signature not verified ---

test_deny_signature_not_verified if {
	deny["build-identity: signature not verified"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [{
			"kind": "build-identity",
			"verified": true,
			"signer": "test",
			"predicate": {"signatureVerified": false, "tree": "abc123"},
		}, good_unit_test],
	}
}

# --- deny: wrong tree ---

test_deny_wrong_tree if {
	deny["build-identity belongs to different content"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [{
			"kind": "build-identity",
			"verified": true,
			"signer": "test",
			"predicate": {"signatureVerified": true, "tree": "different"},
		}, good_unit_test],
	}
}

# --- deny: no unit-test ---

test_deny_no_unit_test if {
	deny["no verified unit-test evidence"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_id],
	}
}

# --- deny: failed tests ---

test_deny_failed_tests if {
	deny["unit-test: failed tests > 0"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_id, {
			"kind": "unit-test",
			"verified": true,
			"signer": "test",
			"predicate": {"failed": 1, "passed": 9},
		}],
	}
}

# --- deny: no security-scan for STAGING ---

test_deny_no_scan_staging if {
	deny["no verified security-scan evidence"] with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_id, good_unit_test],
	}
}

# --- allow: no security-scan for DEV (not required) ---

test_allow_no_scan_dev if {
	allow with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_id, good_unit_test],
	}
}

# --- deny: critical findings in STAGING ---

test_deny_critical_findings if {
	deny["security-scan: critical findings > 0"] with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_id, good_unit_test, {
			"kind": "security-scan",
			"verified": true,
			"signer": "test",
			"predicate": {"critical": 1, "high": 0},
		}],
	}
}
