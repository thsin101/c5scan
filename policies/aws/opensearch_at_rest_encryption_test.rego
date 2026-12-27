package c5scan.aws.opensearch_at_rest_encryption_test

import data.c5scan.aws.opensearch_at_rest_encryption as rule

mock_input(after, after_unknown) := {
	"address": "aws_opensearch_domain.a",
	"type": "aws_opensearch_domain",
	"after": after,
	"after_unknown": after_unknown,
}

test_enabled_passes if {
	count(rule.deny) == 0 with input as mock_input({"encrypt_at_rest": [{"enabled": true}]}, {})
	count(rule.unknown) == 0 with input as mock_input({"encrypt_at_rest": [{"enabled": true}]}, {})
}

test_false_is_denied if {
	r := rule.deny with input as mock_input({"encrypt_at_rest": [{"enabled": false}]}, {})
	r == {"aws_opensearch_domain.a: encryption at rest is not enabled"}
}

test_null_is_denied if {
	count(rule.deny) == 1 with input as mock_input({"encrypt_at_rest": [{"enabled": null}]}, {})
}

test_missing_block_is_denied if {
	count(rule.deny) == 1 with input as mock_input({}, {})
}

test_empty_block_list_is_denied if {
	count(rule.deny) == 1 with input as mock_input({"encrypt_at_rest": []}, {})
}

test_unknown_value_is_reported if {
	after := {"encrypt_at_rest": [{}]}
	after_unknown := {"encrypt_at_rest": [{"enabled": true}]}
	count(rule.deny) == 0 with input as mock_input(after, after_unknown)
	count(rule.unknown) == 1 with input as mock_input(after, after_unknown)
}

test_unknown_block_is_reported if {
	count(rule.unknown) == 1 with input as mock_input({}, {"encrypt_at_rest": true})
}

test_other_type_is_ignored if {
	r := rule.deny with input as {"address": "aws_s3_bucket.a", "type": "aws_s3_bucket", "after": {}, "after_unknown": {}}
	count(r) == 0
}
