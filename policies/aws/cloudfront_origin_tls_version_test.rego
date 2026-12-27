package c5scan.aws.cloudfront_origin_tls_version_test

import data.c5scan.aws.cloudfront_origin_tls_version as rule

mock_input(after, after_unknown) := {
	"address": "aws_cloudfront_distribution.a",
	"type": "aws_cloudfront_distribution",
	"after": after,
	"after_unknown": after_unknown,
}

custom_origin(protocols) := {"origin_id": "app", "custom_origin_config": [{
	"origin_protocol_policy": "https-only",
	"origin_ssl_protocols": protocols,
}]}

test_tls_1_2_only_passes if {
	count(rule.deny) == 0 with input as mock_input({"origin": [custom_origin(["TLSv1.2"])]}, {})
	count(rule.unknown) == 0 with input as mock_input({"origin": [custom_origin(["TLSv1.2"])]}, {})
}

test_old_protocols_are_denied if {
	r := rule.deny with input as mock_input({"origin": [custom_origin(["TLSv1", "TLSv1.1", "TLSv1.2"])]}, {})
	r == {`aws_cloudfront_distribution.a: origin[0] (app) allows protocols older than TLS 1.2: ["TLSv1", "TLSv1.1"]`}
}

test_sslv3_is_denied if {
	count(rule.deny) == 1 with input as mock_input({"origin": [custom_origin(["SSLv3", "TLSv1.2"])]}, {})
}

test_s3_origin_is_ignored if {
	after := {"origin": [{"origin_id": "s3", "custom_origin_config": []}]}
	count(rule.deny) == 0 with input as mock_input(after, {})
}

test_unknown_protocols_are_reported if {
	after := {"origin": [{"origin_id": "app", "custom_origin_config": [{}]}]}
	after_unknown := {"origin": [{"custom_origin_config": [{"origin_ssl_protocols": true}]}]}
	count(rule.deny) == 0 with input as mock_input(after, after_unknown)
	count(rule.unknown) == 1 with input as mock_input(after, after_unknown)
}

test_other_type_is_ignored if {
	after := {"origin": [custom_origin(["TLSv1"])]}
	r := rule.deny with input as {"address": "aws_lb.a", "type": "aws_lb", "after": after, "after_unknown": {}}
	count(r) == 0
}
