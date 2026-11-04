package c5scan.aws.acm_wildcard_test

import data.c5scan.aws.acm_wildcard as rule

mock_input(after, after_unknown) := {
	"address": "aws_acm_certificate.a",
	"type": "aws_acm_certificate",
	"after": after,
	"after_unknown": after_unknown,
}

test_specific_domain_passes if {
	after := {"domain_name": "app.example.com"}
	count(rule.warn) == 0 with input as mock_input(after, {})
	count(rule.unknown) == 0 with input as mock_input(after, {})
}

test_wildcard_warns if {
	after := {"domain_name": "*.example.com"}
	count(rule.warn) == 1 with input as mock_input(after, {})
	count(rule.unknown) == 0 with input as mock_input(after, {})
}

test_false_is_unknown if {
	after := {"domain_name": false}
	count(rule.warn) == 0 with input as mock_input(after, {})
	count(rule.unknown) == 1 with input as mock_input(after, {})
}

test_null_is_unknown if {
	after := {"domain_name": null}
	count(rule.warn) == 0 with input as mock_input(after, {})
	count(rule.unknown) == 1 with input as mock_input(after, {})
}

test_missing_is_unknown if {
	count(rule.warn) == 0 with input as mock_input({}, {})
	count(rule.unknown) == 1 with input as mock_input({}, {})
}

test_after_unknown_is_reported if {
	after_unknown := {"domain_name": true}
	count(rule.warn) == 0 with input as mock_input({}, after_unknown)
	count(rule.unknown) == 1 with input as mock_input({}, after_unknown)
}

test_other_type_is_ignored if {
	r := rule.warn with input as {
		"address": "aws_s3_bucket.a",
		"type": "aws_s3_bucket",
		"after": {"domain_name": "*.example.com"},
		"after_unknown": {},
	}
	count(r) == 0
}
