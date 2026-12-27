package c5scan.aws.cloudfront_origin_https_test

import data.c5scan.aws.cloudfront_origin_https as rule

mock_input(after, after_unknown) := {
	"address": "aws_cloudfront_distribution.a",
	"type": "aws_cloudfront_distribution",
	"after": after,
	"after_unknown": after_unknown,
}

custom_origin(id, policy) := {"origin_id": id, "custom_origin_config": [{
	"origin_protocol_policy": policy,
	"origin_ssl_protocols": ["TLSv1.2"],
}]}

test_https_only_passes if {
	count(rule.deny) == 0 with input as mock_input({"origin": [custom_origin("app", "https-only")]}, {})
}

test_match_viewer_passes if {
	count(rule.deny) == 0 with input as mock_input({"origin": [custom_origin("app", "match-viewer")]}, {})
}

test_http_only_is_denied if {
	r := rule.deny with input as mock_input({"origin": [custom_origin("app", "http-only")]}, {})
	r == {"aws_cloudfront_distribution.a: origin[0] (app) does not use HTTPS to the origin"}
}

test_null_policy_is_denied if {
	count(rule.deny) == 1 with input as mock_input({"origin": [custom_origin("app", null)]}, {})
}

test_each_origin_is_checked if {
	after := {"origin": [
		custom_origin("a", "http-only"),
		custom_origin("b", "https-only"),
		custom_origin("c", "http-only"),
	]}
	count(rule.deny) == 2 with input as mock_input(after, {})
}

test_s3_origin_is_ignored if {
	after := {"origin": [{"origin_id": "s3", "custom_origin_config": [], "s3_origin_config": [{}]}]}
	count(rule.deny) == 0 with input as mock_input(after, {})
}

test_unknown_policy_is_reported if {
	after := {"origin": [{"origin_id": "app", "custom_origin_config": [{}]}]}
	after_unknown := {"origin": [{"custom_origin_config": [{"origin_protocol_policy": true}]}]}
	count(rule.deny) == 0 with input as mock_input(after, after_unknown)
	count(rule.unknown) == 1 with input as mock_input(after, after_unknown)
}

test_unknown_origins_are_reported if {
	count(rule.unknown) == 1 with input as mock_input({}, {"origin": true})
}

test_other_type_is_ignored if {
	after := {"origin": [custom_origin("app", "http-only")]}
	r := rule.deny with input as {"address": "aws_lb.a", "type": "aws_lb", "after": after, "after_unknown": {}}
	count(r) == 0
}
