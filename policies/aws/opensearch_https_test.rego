package c5scan.aws.opensearch_https_test

import data.c5scan.aws.opensearch_https as rule

mock_input(after, after_unknown) := {
	"address": "aws_opensearch_domain.a",
	"type": "aws_opensearch_domain",
	"after": after,
	"after_unknown": after_unknown,
}

with_values(https, node) := {
	"domain_endpoint_options": [{"enforce_https": https}],
	"node_to_node_encryption": [{"enabled": node}],
}

test_both_enabled_passes if {
	after := with_values(true, true)
	count(rule.deny) == 0 with input as mock_input(after, {})
	count(rule.unknown) == 0 with input as mock_input(after, {})
}

test_https_false_is_denied if {
	r := rule.deny with input as mock_input(with_values(false, true), {})
	r == {"aws_opensearch_domain.a: HTTPS is not enforced"}
}

test_node_false_is_denied if {
	r := rule.deny with input as mock_input(with_values(true, false), {})
	r == {"aws_opensearch_domain.a: node-to-node encryption is not enabled"}
}

test_both_false_are_denied if {
	count(rule.deny) == 2 with input as mock_input(with_values(false, false), {})
}

test_null_values_are_denied if {
	count(rule.deny) == 2 with input as mock_input(with_values(null, null), {})
}

test_missing_fields_are_denied if {
	after := {"domain_endpoint_options": [{}], "node_to_node_encryption": [{}]}
	count(rule.deny) == 2 with input as mock_input(after, {})
}

test_missing_blocks_are_denied if {
	count(rule.deny) == 2 with input as mock_input({}, {})
}

test_unknown_values_are_reported if {
	after := {"domain_endpoint_options": [{}], "node_to_node_encryption": [{}]}
	after_unknown := {
		"domain_endpoint_options": [{"enforce_https": true}],
		"node_to_node_encryption": [{"enabled": true}],
	}
	count(rule.deny) == 0 with input as mock_input(after, after_unknown)
	count(rule.unknown) == 2 with input as mock_input(after, after_unknown)
}

test_unknown_blocks_are_reported if {
	after_unknown := {"domain_endpoint_options": true, "node_to_node_encryption": true}
	count(rule.deny) == 0 with input as mock_input({}, after_unknown)
	count(rule.unknown) == 2 with input as mock_input({}, after_unknown)
}

test_unknown_https_does_not_hide_node_failure if {
	after := {"node_to_node_encryption": [{"enabled": false}]}
	after_unknown := {"domain_endpoint_options": true}
	count(rule.deny) == 1 with input as mock_input(after, after_unknown)
	count(rule.unknown) == 1 with input as mock_input(after, after_unknown)
}

test_other_type_is_ignored if {
	r := rule.deny with input as {
		"address": "aws_s3_bucket.a",
		"type": "aws_s3_bucket",
		"after": {},
		"after_unknown": {},
	}
	count(r) == 0
}
