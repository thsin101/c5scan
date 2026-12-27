package c5scan.aws.opensearch_tls_policy_test

import data.c5scan.aws.opensearch_tls_policy as rule

mock_input(after, after_unknown) := {
	"address": "aws_opensearch_domain.a",
	"type": "aws_opensearch_domain",
	"after": after,
	"after_unknown": after_unknown,
}

with_policy(policy) := {"domain_endpoint_options": [{"enforce_https": true, "tls_security_policy": policy}]}

test_pfs_policy_passes if {
	count(rule.deny) == 0 with input as mock_input(with_policy("Policy-Min-TLS-1-2-PFS-2023-10"), {})
	count(rule.unknown) == 0 with input as mock_input(with_policy("Policy-Min-TLS-1-2-PFS-2023-10"), {})
}

test_policy_without_forward_secrecy_is_denied if {
	count(rule.deny) == 1 with input as mock_input(with_policy("Policy-Min-TLS-1-2-2019-07"), {})
}

test_tls_1_0_is_denied if {
	r := rule.deny with input as mock_input(with_policy("Policy-Min-TLS-1-0-2019-07"), {})
	r == {"aws_opensearch_domain.a: tls_security_policy is not on the allowlist (TLS 1.2+ with forward secrecy)"}
}

test_null_is_denied if {
	count(rule.deny) == 1 with input as mock_input(with_policy(null), {})
}

test_missing_block_is_denied if {
	count(rule.deny) == 1 with input as mock_input({}, {})
}

test_unknown_policy_is_reported if {
	after := {"domain_endpoint_options": [{}]}
	after_unknown := {"domain_endpoint_options": [{"tls_security_policy": true}]}
	count(rule.deny) == 0 with input as mock_input(after, after_unknown)
	count(rule.unknown) == 1 with input as mock_input(after, after_unknown)
}

test_other_type_is_ignored if {
	r := rule.deny with input as {"address": "aws_s3_bucket.a", "type": "aws_s3_bucket", "after": {}, "after_unknown": {}}
	count(r) == 0
}
