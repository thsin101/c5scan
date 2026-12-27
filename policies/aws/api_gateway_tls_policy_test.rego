package c5scan.aws.api_gateway_tls_policy_test

import data.c5scan.aws.api_gateway_tls_policy as rule

mock_input(after, after_unknown) := {
	"address": "aws_api_gateway_domain_name.a",
	"type": "aws_api_gateway_domain_name",
	"after": after,
	"after_unknown": after_unknown,
}

test_tls_1_2_passes if {
	count(rule.deny) == 0 with input as mock_input({"security_policy": "TLS_1_2"}, {})
	count(rule.unknown) == 0 with input as mock_input({"security_policy": "TLS_1_2"}, {})
}

test_enhanced_tls13_policy_passes if {
	count(rule.deny) == 0 with input as mock_input({"security_policy": "SecurityPolicy_TLS13_1_3_2025_09"}, {})
}

test_tls_1_0_is_denied if {
	r := rule.deny with input as mock_input({"security_policy": "TLS_1_0"}, {})
	r == {"aws_api_gateway_domain_name.a: security_policy does not require TLS 1.2 or newer"}
}

test_null_is_denied if {
	count(rule.deny) == 1 with input as mock_input({"security_policy": null}, {})
}

test_missing_is_denied if {
	count(rule.deny) == 1 with input as mock_input({}, {})
}

test_unknown_is_reported if {
	count(rule.deny) == 0 with input as mock_input({}, {"security_policy": true})
	count(rule.unknown) == 1 with input as mock_input({}, {"security_policy": true})
}

test_other_type_is_ignored if {
	r := rule.deny with input as {"address": "aws_s3_bucket.a", "type": "aws_s3_bucket", "after": {}, "after_unknown": {}}
	count(r) == 0
}
