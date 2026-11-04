package c5scan.aws.cloudfront_tls_version_test

import data.c5scan.aws.cloudfront_tls_version as rule

mock_input(after, after_unknown) := {
	"address": "aws_cloudfront_distribution.a",
	"type": "aws_cloudfront_distribution",
	"after": after,
	"after_unknown": after_unknown,
}

with_version(version) := {"viewer_certificate": [{"minimum_protocol_version": version}]}

test_minimum_allowed_version_passes if {
	after := with_version("TLSv1.2_2021")
	count(rule.deny) == 0 with input as mock_input(after, {})
	count(rule.unknown) == 0 with input as mock_input(after, {})
}

test_newer_versions_pass if {
	count(rule.deny) == 0 with input as mock_input(with_version("TLSv1.2_2025"), {})
	count(rule.deny) == 0 with input as mock_input(with_version("TLSv1.3_2025"), {})
}

test_older_version_is_denied if {
	count(rule.deny) == 1 with input as mock_input(with_version("TLSv1.2_2019"), {})
}

test_default_certificate_version_is_denied if {
	count(rule.deny) == 1 with input as mock_input(with_version("TLSv1"), {})
}

test_false_is_denied if {
	count(rule.deny) == 1 with input as mock_input(with_version(false), {})
}

test_null_is_denied if {
	count(rule.deny) == 1 with input as mock_input(with_version(null), {})
}

test_field_missing_is_denied if {
	count(rule.deny) == 1 with input as mock_input({"viewer_certificate": [{}]}, {})
}

test_block_missing_is_denied if {
	count(rule.deny) == 1 with input as mock_input({}, {})
}

test_unknown_value_is_reported if {
	after := {"viewer_certificate": [{}]}
	after_unknown := {"viewer_certificate": [{"minimum_protocol_version": true}]}
	count(rule.deny) == 0 with input as mock_input(after, after_unknown)
	count(rule.unknown) == 1 with input as mock_input(after, after_unknown)
}

test_unknown_block_is_reported if {
	after_unknown := {"viewer_certificate": true}
	count(rule.deny) == 0 with input as mock_input({}, after_unknown)
	count(rule.unknown) == 1 with input as mock_input({}, after_unknown)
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
